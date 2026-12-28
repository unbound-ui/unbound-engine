use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_i18n_overlay::{DEFAULT_FALLBACK_LOCALE, normalize_locale_tag};
use crate::narrative_media_bundle::{
    LipSyncCue, LipSyncViseme, MAX_LIP_SYNC_WEIGHT_PERMILLE, validate_narrative_line_key,
    validate_narrative_scene_id, validate_narrative_virtual_path,
};

pub const I18N_VOICEOVER_DUBBING_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_I18N_VOICEOVER_DUBBING_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const VOICEOVER_BPS_DENOMINATOR: u32 = 10_000;
pub const DEFAULT_VOICEOVER_LIP_SYNC_TOLERANCE_MS: u32 = 120;
pub const MAX_VOICEOVER_LIP_SYNC_TOLERANCE_MS: u32 = 5_000;
pub const DEFAULT_VOICEOVER_MAX_EXPANSION_BPS: u32 = 1_500;
pub const DEFAULT_VOICEOVER_MAX_COMPRESSION_BPS: u32 = 1_500;
pub const MAX_VOICEOVER_DURATION_EXPANSION_BPS: u32 = 50_000;
pub const MAX_VOICEOVER_DURATION_COMPRESSION_BPS: u32 = 9_999;
pub const DEFAULT_VOICEOVER_MAX_TRACK_DURATION_MS: u32 = 300_000;
pub const MAX_VOICEOVER_TRACK_DURATION_MS: u32 = 600_000;
pub const MAX_VOICEOVER_CUES: usize = 32_768;
pub const MAX_VOICEOVER_TRACKS_PER_CUE: usize = 64;
pub const MAX_VOICEOVER_LIP_SYNC_CUES_PER_TRACK: usize = 2_048;
pub const MAX_VOICEOVER_LOCKED_MASTER_LOCALES: usize = 64;
pub const MAX_VOICEOVER_PROTECTED_SPEAKERS: usize = 4_096;
pub const MAX_VOICEOVER_PROTECTED_VOICES_PER_SPEAKER: usize = 64;
pub const MAX_VOICEOVER_WORKSPACE_ID_LEN: usize = 128;
pub const MAX_VOICEOVER_PATCH_ID_LEN: usize = 128;
pub const MAX_VOICEOVER_SPEAKER_ID_LEN: usize = 128;
pub const MAX_VOICEOVER_ACTOR_ID_LEN: usize = 128;
pub const MAX_VOICEOVER_LOCALE_LEN: usize = 64;
pub const MIN_VOICEOVER_APPROVAL_TOKEN_LEN: usize = 8;
pub const MAX_VOICEOVER_APPROVAL_TOKEN_LEN: usize = 128;

pub const I18N_VOICEOVER_DUBBING_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-voiceover-dubbing-snapshot:v1\0";
pub const I18N_VOICEOVER_DUBBING_DELTA_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-voiceover-dubbing-delta-payload:v1\0";
pub const I18N_VOICEOVER_DUBBING_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-voiceover-dubbing-delta-patch:v1\0";
pub const I18N_VOICEOVER_DUBBING_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-voiceover-dubbing-delta-rollback:v1\0";
pub const I18N_VOICEOVER_DUBBING_PREFLIGHT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-voiceover-dubbing-preflight:v1\0";
pub const I18N_VOICEOVER_DUBBING_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-voiceover-dubbing-diagnostic:v1\0";
pub const I18N_VOICEOVER_DUBBING_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-voiceover-dubbing-verification:v1\0";
pub const I18N_VOICEOVER_DUBBING_CONFLICT_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-voiceover-dubbing-conflict-report:v1\0";

const MAX_JSON_NESTING_DEPTH: usize = 32;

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
pub enum I18nVoiceoverDubbingDeltaPatchError {
    InvalidIdentifier {
        kind: &'static str,
        value: String,
        reason: String,
    },
    InvalidLocale {
        locale: String,
        reason: String,
    },
    InvalidApprovalToken {
        reason: String,
    },
    InvalidBudgetPolicy {
        reason: String,
    },
    InvalidTrackBinding {
        cue_id: String,
        locale: String,
        reason: String,
    },
    LipSyncToleranceExceeded {
        cue_id: String,
        locale: String,
        offset_ms: u32,
        max_tolerance_ms: u32,
    },
    DurationBudgetExceeded {
        cue_id: String,
        locale: String,
        duration_ms: u32,
        min_allowed_ms: u32,
        max_allowed_ms: u32,
    },
    CompressionRatioOutOfRange {
        cue_id: String,
        locale: String,
        ratio_bps: u32,
        min_ratio_bps: u32,
        max_ratio_bps: u32,
    },
    InvalidCueEntry {
        cue_id: String,
        reason: String,
    },
    DuplicateCue {
        cue_id: String,
    },
    LimitExceeded {
        kind: &'static str,
        count: usize,
        max: usize,
    },
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SizeLimitExceeded {
        bytes: usize,
        max_bytes: usize,
    },
    WorkspaceMismatch {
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
    SnapshotDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    PayloadDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    PatchDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    RollbackPlanDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    LockedMasterLocaleMutationDenied {
        locales: Vec<String>,
        reason: String,
    },
    ProtectedSpeakerVoiceMutationDenied {
        speakers: Vec<String>,
        reason: String,
    },
    PatchConflict {
        reason: String,
    },
    InvalidPayload {
        reason: String,
    },
    Serialize {
        format: &'static str,
        message: String,
    },
    Deserialize {
        format: &'static str,
        message: String,
    },
}

impl fmt::Display for I18nVoiceoverDubbingDeltaPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier {
                kind,
                value,
                reason,
            } => write!(f, "invalid {kind} `{value}`: {reason}"),
            Self::InvalidLocale { locale, reason } => {
                write!(f, "invalid locale `{locale}`: {reason}")
            }
            Self::InvalidApprovalToken { reason } => {
                write!(f, "invalid approval token: {reason}")
            }
            Self::InvalidBudgetPolicy { reason } => {
                write!(f, "invalid voiceover budget policy: {reason}")
            }
            Self::InvalidTrackBinding {
                cue_id,
                locale,
                reason,
            } => write!(
                f,
                "invalid voiceover track binding for cue `{cue_id}` locale `{locale}`: {reason}"
            ),
            Self::LipSyncToleranceExceeded {
                cue_id,
                locale,
                offset_ms,
                max_tolerance_ms,
            } => write!(
                f,
                "lip-sync tolerance exceeded for cue `{cue_id}` locale `{locale}`: offset {offset_ms}ms > limit {max_tolerance_ms}ms"
            ),
            Self::DurationBudgetExceeded {
                cue_id,
                locale,
                duration_ms,
                min_allowed_ms,
                max_allowed_ms,
            } => write!(
                f,
                "duration budget exceeded for cue `{cue_id}` locale `{locale}`: {duration_ms}ms outside [{min_allowed_ms}ms, {max_allowed_ms}ms]"
            ),
            Self::CompressionRatioOutOfRange {
                cue_id,
                locale,
                ratio_bps,
                min_ratio_bps,
                max_ratio_bps,
            } => write!(
                f,
                "compression ratio out of range for cue `{cue_id}` locale `{locale}`: {ratio_bps} bps outside [{min_ratio_bps}, {max_ratio_bps}]"
            ),
            Self::InvalidCueEntry { cue_id, reason } => {
                write!(f, "invalid voiceover cue `{cue_id}`: {reason}")
            }
            Self::DuplicateCue { cue_id } => write!(f, "duplicate voiceover cue `{cue_id}`"),
            Self::LimitExceeded { kind, count, max } => {
                write!(f, "{kind} count {count} exceeds maximum {max}")
            }
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported schema version: expected {expected}, found {actual}"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => {
                write!(f, "serialized size {bytes} exceeds maximum {max_bytes}")
            }
            Self::WorkspaceMismatch { expected, actual } => write!(
                f,
                "workspace_id mismatch: expected `{expected}`, found `{actual}`"
            ),
            Self::BaseDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "base snapshot digest mismatch: expected `{expected_hex}`, found `{actual_hex}`"
            ),
            Self::TargetDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "target snapshot digest mismatch: expected `{expected_hex}`, found `{actual_hex}`"
            ),
            Self::SnapshotDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "snapshot digest mismatch: expected `{expected_hex}`, found `{actual_hex}`"
            ),
            Self::PayloadDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "payload digest mismatch: expected `{expected_hex}`, found `{actual_hex}`"
            ),
            Self::PatchDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "patch digest mismatch: expected `{expected_hex}`, found `{actual_hex}`"
            ),
            Self::RollbackPlanDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "rollback plan digest mismatch: expected `{expected_hex}`, found `{actual_hex}`"
            ),
            Self::LockedMasterLocaleMutationDenied { locales, reason } => write!(
                f,
                "locked master locale mutation denied for [{}]: {reason}",
                locales.join(", ")
            ),
            Self::ProtectedSpeakerVoiceMutationDenied { speakers, reason } => write!(
                f,
                "protected speaker voice mutation denied for [{}]: {reason}",
                speakers.join(", ")
            ),
            Self::PatchConflict { reason } => write!(f, "voiceover patch conflict: {reason}"),
            Self::InvalidPayload { reason } => {
                write!(f, "invalid voiceover patch payload: {reason}")
            }
            Self::Serialize { format, message } => {
                write!(f, "failed to serialize {format}: {message}")
            }
            Self::Deserialize { format, message } => {
                write!(f, "failed to deserialize {format}: {message}")
            }
        }
    }
}

impl std::error::Error for I18nVoiceoverDubbingDeltaPatchError {}

impl From<I18nVoiceoverDubbingDeltaPatchError> for AssetError {
    fn from(err: I18nVoiceoverDubbingDeltaPatchError) -> Self {
        Self::Serialize {
            message: err.to_string(),
        }
    }
}

pub fn validate_voiceover_identifier(
    kind: &'static str,
    raw: &str,
    max_len: usize,
) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
    if raw.is_empty() || raw.len() > max_len {
        return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidIdentifier {
            kind,
            value: raw.to_owned(),
            reason: format!("length must be in 1..={max_len}"),
        });
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidIdentifier {
            kind,
            value: raw.to_owned(),
            reason: String::from("only ASCII alphanumeric, '_', '-', '.', ':' are allowed"),
        });
    }
    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidIdentifier {
            kind,
            value: raw.to_owned(),
            reason: String::from("cannot start/end with '.' or contain '..'"),
        });
    }
    Ok(raw.to_owned())
}

pub fn validate_voiceover_locale(raw: &str) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
    if raw.is_empty() || raw.len() > MAX_VOICEOVER_LOCALE_LEN {
        return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidLocale {
            locale: raw.to_owned(),
            reason: format!("length must be in 1..={MAX_VOICEOVER_LOCALE_LEN}"),
        });
    }
    normalize_locale_tag(raw).map_err(|err| I18nVoiceoverDubbingDeltaPatchError::InvalidLocale {
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

pub fn validate_voiceover_approval_token(
    raw: &str,
) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
    if raw.len() < MIN_VOICEOVER_APPROVAL_TOKEN_LEN || raw.len() > MAX_VOICEOVER_APPROVAL_TOKEN_LEN
    {
        return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidApprovalToken {
            reason: format!(
                "length must be in {MIN_VOICEOVER_APPROVAL_TOKEN_LEN}..={MAX_VOICEOVER_APPROVAL_TOKEN_LEN}"
            ),
        });
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
    {
        return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidApprovalToken {
            reason: String::from("only ASCII alphanumeric, '_', '-', '.', ':', '/' are allowed"),
        });
    }
    Ok(raw.to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceoverDubbingBudgetPolicy {
    pub lip_sync_tolerance_ms: u32,
    pub max_duration_expansion_bps: u32,
    pub max_duration_compression_bps: u32,
    pub max_track_duration_ms: u32,
}

impl Default for VoiceoverDubbingBudgetPolicy {
    fn default() -> Self {
        Self {
            lip_sync_tolerance_ms: DEFAULT_VOICEOVER_LIP_SYNC_TOLERANCE_MS,
            max_duration_expansion_bps: DEFAULT_VOICEOVER_MAX_EXPANSION_BPS,
            max_duration_compression_bps: DEFAULT_VOICEOVER_MAX_COMPRESSION_BPS,
            max_track_duration_ms: DEFAULT_VOICEOVER_MAX_TRACK_DURATION_MS,
        }
    }
}

impl VoiceoverDubbingBudgetPolicy {
    pub fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        if self.lip_sync_tolerance_ms > MAX_VOICEOVER_LIP_SYNC_TOLERANCE_MS {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidBudgetPolicy {
                reason: format!(
                    "lip_sync_tolerance_ms {} exceeds max {MAX_VOICEOVER_LIP_SYNC_TOLERANCE_MS}",
                    self.lip_sync_tolerance_ms
                ),
            });
        }
        if self.max_duration_expansion_bps > MAX_VOICEOVER_DURATION_EXPANSION_BPS {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidBudgetPolicy {
                reason: format!(
                    "max_duration_expansion_bps {} exceeds max {MAX_VOICEOVER_DURATION_EXPANSION_BPS}",
                    self.max_duration_expansion_bps
                ),
            });
        }
        if self.max_duration_compression_bps > MAX_VOICEOVER_DURATION_COMPRESSION_BPS {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidBudgetPolicy {
                reason: format!(
                    "max_duration_compression_bps {} exceeds max {MAX_VOICEOVER_DURATION_COMPRESSION_BPS}",
                    self.max_duration_compression_bps
                ),
            });
        }
        if self.max_track_duration_ms == 0
            || self.max_track_duration_ms > MAX_VOICEOVER_TRACK_DURATION_MS
        {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidBudgetPolicy {
                reason: format!(
                    "max_track_duration_ms {} must be in 1..={MAX_VOICEOVER_TRACK_DURATION_MS}",
                    self.max_track_duration_ms
                ),
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn allowed_duration_bounds_ms(
        &self,
        master_duration_ms: u32,
        expansion_override_bps: Option<u32>,
    ) -> (u32, u32) {
        let expansion_bps = expansion_override_bps.unwrap_or(self.max_duration_expansion_bps);
        let denom = u64::from(VOICEOVER_BPS_DENOMINATOR);
        let master = u64::from(master_duration_ms);
        let min_bps =
            u64::from(VOICEOVER_BPS_DENOMINATOR.saturating_sub(self.max_duration_compression_bps));
        let max_bps = u64::from(VOICEOVER_BPS_DENOMINATOR) + u64::from(expansion_bps);
        let min_ms = (master * min_bps) / denom;
        let max_ms = ((master * max_bps) / denom).min(u64::from(self.max_track_duration_ms));
        (
            u32::try_from(min_ms).unwrap_or(u32::MAX),
            u32::try_from(max_ms).unwrap_or(self.max_track_duration_ms),
        )
    }

    #[must_use]
    pub fn allowed_compression_ratio_bounds_bps(
        &self,
        expansion_override_bps: Option<u32>,
    ) -> (u32, u32) {
        let expansion_bps = expansion_override_bps.unwrap_or(self.max_duration_expansion_bps);
        let min_ratio = VOICEOVER_BPS_DENOMINATOR.saturating_sub(self.max_duration_compression_bps);
        let max_ratio = VOICEOVER_BPS_DENOMINATOR.saturating_add(expansion_bps);
        (min_ratio, max_ratio)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceoverTrackBinding {
    pub audio_asset_path: String,
    #[serde(with = "hex32_serde")]
    pub audio_content_blake3: [u8; 32],
    pub voice_actor_id: String,
    pub start_ms: u32,
    pub end_ms: u32,
    pub duration_ms: u32,
    pub lip_sync_offset_ms: u32,
    pub lip_sync_tolerance_override_ms: Option<u32>,
    pub duration_margin_bps_override: Option<u32>,
    pub compression_ratio_bps: u32,
    pub lip_sync_cues: Vec<LipSyncCue>,
}

impl VoiceoverTrackBinding {
    pub fn validate(
        &self,
        cue_id: &str,
        locale: &str,
        master_duration_ms: u32,
        policy: &VoiceoverDubbingBudgetPolicy,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        let normalized_path =
            validate_narrative_virtual_path(&self.audio_asset_path).map_err(|err| {
                I18nVoiceoverDubbingDeltaPatchError::InvalidTrackBinding {
                    cue_id: cue_id.to_owned(),
                    locale: locale.to_owned(),
                    reason: err.to_string(),
                }
            })?;
        if normalized_path != self.audio_asset_path {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidTrackBinding {
                cue_id: cue_id.to_owned(),
                locale: locale.to_owned(),
                reason: format!(
                    "audio_asset_path `{}` is not canonical (expected `{normalized_path}`)",
                    self.audio_asset_path
                ),
            });
        }
        validate_voiceover_identifier(
            "voice_actor_id",
            &self.voice_actor_id,
            MAX_VOICEOVER_ACTOR_ID_LEN,
        )?;
        if self.end_ms <= self.start_ms {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidTrackBinding {
                cue_id: cue_id.to_owned(),
                locale: locale.to_owned(),
                reason: format!(
                    "end_ms {} must be greater than start_ms {}",
                    self.end_ms, self.start_ms
                ),
            });
        }
        let span_ms = self.end_ms - self.start_ms;
        if self.duration_ms != span_ms {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidTrackBinding {
                cue_id: cue_id.to_owned(),
                locale: locale.to_owned(),
                reason: format!(
                    "duration_ms {} does not match end_ms - start_ms ({span_ms})",
                    self.duration_ms
                ),
            });
        }
        if self.duration_ms > policy.max_track_duration_ms {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidTrackBinding {
                cue_id: cue_id.to_owned(),
                locale: locale.to_owned(),
                reason: format!(
                    "duration_ms {} exceeds max_track_duration_ms {}",
                    self.duration_ms, policy.max_track_duration_ms
                ),
            });
        }
        if let Some(tol_override) = self.lip_sync_tolerance_override_ms
            && tol_override > MAX_VOICEOVER_LIP_SYNC_TOLERANCE_MS
        {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidTrackBinding {
                cue_id: cue_id.to_owned(),
                locale: locale.to_owned(),
                reason: format!(
                    "lip_sync_tolerance_override_ms {tol_override} exceeds max {MAX_VOICEOVER_LIP_SYNC_TOLERANCE_MS}"
                ),
            });
        }
        if let Some(margin_override) = self.duration_margin_bps_override
            && margin_override > MAX_VOICEOVER_DURATION_EXPANSION_BPS
        {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidTrackBinding {
                cue_id: cue_id.to_owned(),
                locale: locale.to_owned(),
                reason: format!(
                    "duration_margin_bps_override {margin_override} exceeds max {MAX_VOICEOVER_DURATION_EXPANSION_BPS}"
                ),
            });
        }

        let effective_tolerance_ms = self
            .lip_sync_tolerance_override_ms
            .unwrap_or(policy.lip_sync_tolerance_ms);
        if self.lip_sync_offset_ms > effective_tolerance_ms {
            return Err(
                I18nVoiceoverDubbingDeltaPatchError::LipSyncToleranceExceeded {
                    cue_id: cue_id.to_owned(),
                    locale: locale.to_owned(),
                    offset_ms: self.lip_sync_offset_ms,
                    max_tolerance_ms: effective_tolerance_ms,
                },
            );
        }

        let (min_allowed_ms, max_allowed_ms) = policy
            .allowed_duration_bounds_ms(master_duration_ms, self.duration_margin_bps_override);
        if self.duration_ms < min_allowed_ms || self.duration_ms > max_allowed_ms {
            return Err(
                I18nVoiceoverDubbingDeltaPatchError::DurationBudgetExceeded {
                    cue_id: cue_id.to_owned(),
                    locale: locale.to_owned(),
                    duration_ms: self.duration_ms,
                    min_allowed_ms,
                    max_allowed_ms,
                },
            );
        }

        let (min_ratio_bps, max_ratio_bps) =
            policy.allowed_compression_ratio_bounds_bps(self.duration_margin_bps_override);
        if self.compression_ratio_bps < min_ratio_bps || self.compression_ratio_bps > max_ratio_bps
        {
            return Err(
                I18nVoiceoverDubbingDeltaPatchError::CompressionRatioOutOfRange {
                    cue_id: cue_id.to_owned(),
                    locale: locale.to_owned(),
                    ratio_bps: self.compression_ratio_bps,
                    min_ratio_bps,
                    max_ratio_bps,
                },
            );
        }

        if self.lip_sync_cues.len() > MAX_VOICEOVER_LIP_SYNC_CUES_PER_TRACK {
            return Err(I18nVoiceoverDubbingDeltaPatchError::LimitExceeded {
                kind: "lip_sync_cues",
                count: self.lip_sync_cues.len(),
                max: MAX_VOICEOVER_LIP_SYNC_CUES_PER_TRACK,
            });
        }
        let max_cue_end = u64::from(self.duration_ms) + u64::from(effective_tolerance_ms);
        let mut prev_at_ms = 0_u32;
        for (idx, cue) in self.lip_sync_cues.iter().enumerate() {
            if cue.duration_ms == 0 {
                return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidTrackBinding {
                    cue_id: cue_id.to_owned(),
                    locale: locale.to_owned(),
                    reason: format!("lip_sync_cues[{idx}] duration_ms must be > 0"),
                });
            }
            if cue.weight_permille > MAX_LIP_SYNC_WEIGHT_PERMILLE {
                return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidTrackBinding {
                    cue_id: cue_id.to_owned(),
                    locale: locale.to_owned(),
                    reason: format!(
                        "lip_sync_cues[{idx}] weight_permille {} exceeds {MAX_LIP_SYNC_WEIGHT_PERMILLE}",
                        cue.weight_permille
                    ),
                });
            }
            if idx > 0 && cue.at_ms < prev_at_ms {
                return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidTrackBinding {
                    cue_id: cue_id.to_owned(),
                    locale: locale.to_owned(),
                    reason: format!(
                        "lip_sync_cues[{idx}] at_ms {} is earlier than previous {prev_at_ms}",
                        cue.at_ms
                    ),
                });
            }
            let cue_end = u64::from(cue.at_ms) + u64::from(cue.duration_ms);
            if cue_end > max_cue_end {
                return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidTrackBinding {
                    cue_id: cue_id.to_owned(),
                    locale: locale.to_owned(),
                    reason: format!(
                        "lip_sync_cues[{idx}] end {cue_end}ms exceeds track duration + tolerance ({max_cue_end}ms)"
                    ),
                });
            }
            prev_at_ms = cue.at_ms;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceoverDubbingCueEntry {
    pub cue_id: String,
    pub scene_id: String,
    pub speaker_id: String,
    pub master_duration_ms: u32,
    pub tracks: BTreeMap<String, VoiceoverTrackBinding>,
}

impl VoiceoverDubbingCueEntry {
    pub fn validate(
        &self,
        expected_cue_id: &str,
        policy: &VoiceoverDubbingBudgetPolicy,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        if self.cue_id != expected_cue_id {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidCueEntry {
                cue_id: expected_cue_id.to_owned(),
                reason: format!(
                    "cue_id `{}` does not match map key `{expected_cue_id}`",
                    self.cue_id
                ),
            });
        }
        validate_narrative_line_key(&self.cue_id).map_err(|err| {
            I18nVoiceoverDubbingDeltaPatchError::InvalidCueEntry {
                cue_id: self.cue_id.clone(),
                reason: err.to_string(),
            }
        })?;
        validate_narrative_scene_id(&self.scene_id).map_err(|err| {
            I18nVoiceoverDubbingDeltaPatchError::InvalidCueEntry {
                cue_id: self.cue_id.clone(),
                reason: err.to_string(),
            }
        })?;
        validate_voiceover_identifier(
            "speaker_id",
            &self.speaker_id,
            MAX_VOICEOVER_SPEAKER_ID_LEN,
        )?;
        if self.master_duration_ms == 0 || self.master_duration_ms > policy.max_track_duration_ms {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidCueEntry {
                cue_id: self.cue_id.clone(),
                reason: format!(
                    "master_duration_ms {} must be in 1..={}",
                    self.master_duration_ms, policy.max_track_duration_ms
                ),
            });
        }
        if self.tracks.is_empty() {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidCueEntry {
                cue_id: self.cue_id.clone(),
                reason: String::from("tracks must not be empty"),
            });
        }
        if self.tracks.len() > MAX_VOICEOVER_TRACKS_PER_CUE {
            return Err(I18nVoiceoverDubbingDeltaPatchError::LimitExceeded {
                kind: "tracks_per_cue",
                count: self.tracks.len(),
                max: MAX_VOICEOVER_TRACKS_PER_CUE,
            });
        }
        for (locale, track) in &self.tracks {
            let canonical_locale = validate_voiceover_locale(locale)?;
            if canonical_locale != *locale {
                return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidLocale {
                    locale: locale.clone(),
                    reason: format!("locale key must be canonical `{canonical_locale}`"),
                });
            }
            track.validate(&self.cue_id, locale, self.master_duration_ms, policy)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub master_locale: String,
    pub budget_policy: VoiceoverDubbingBudgetPolicy,
    pub locked_master_locales: BTreeSet<String>,
    pub protected_speaker_voices: BTreeMap<String, BTreeSet<String>>,
    pub cues: BTreeMap<String, VoiceoverDubbingCueEntry>,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest_blake3: [u8; 32],
}

impl I18nVoiceoverDubbingSnapshot {
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_VOICEOVER_DUBBING_SNAPSHOT_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_str(&mut hasher, &self.workspace_id);
        hash_str(&mut hasher, &self.master_locale);
        hash_budget_policy(&mut hasher, &self.budget_policy);
        hash_str_set(&mut hasher, &self.locked_master_locales);
        hash_protected_speaker_voices(&mut hasher, &self.protected_speaker_voices);
        hash_u64(&mut hasher, self.cues.len() as u64);
        for (cue_id, entry) in &self.cues {
            hash_str(&mut hasher, cue_id);
            hash_cue_entry(&mut hasher, entry);
        }
        *hasher.finalize().as_bytes()
    }

    pub fn recompute_digest(&mut self) {
        self.snapshot_digest_blake3 = self.compute_digest();
    }

    pub fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        if self.schema_version != I18N_VOICEOVER_DUBBING_DELTA_SCHEMA_VERSION {
            return Err(
                I18nVoiceoverDubbingDeltaPatchError::UnsupportedSchemaVersion {
                    expected: I18N_VOICEOVER_DUBBING_DELTA_SCHEMA_VERSION,
                    actual: self.schema_version,
                },
            );
        }
        validate_voiceover_identifier(
            "workspace_id",
            &self.workspace_id,
            MAX_VOICEOVER_WORKSPACE_ID_LEN,
        )?;
        let canonical_master = validate_voiceover_locale(&self.master_locale)?;
        if canonical_master != self.master_locale {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidLocale {
                locale: self.master_locale.clone(),
                reason: format!("master_locale must be canonical `{canonical_master}`"),
            });
        }
        self.budget_policy.validate()?;

        if self.locked_master_locales.len() > MAX_VOICEOVER_LOCKED_MASTER_LOCALES {
            return Err(I18nVoiceoverDubbingDeltaPatchError::LimitExceeded {
                kind: "locked_master_locales",
                count: self.locked_master_locales.len(),
                max: MAX_VOICEOVER_LOCKED_MASTER_LOCALES,
            });
        }
        for locale in &self.locked_master_locales {
            let canonical = validate_voiceover_locale(locale)?;
            if canonical != *locale {
                return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidLocale {
                    locale: locale.clone(),
                    reason: format!("locked locale must be canonical `{canonical}`"),
                });
            }
        }

        if self.protected_speaker_voices.len() > MAX_VOICEOVER_PROTECTED_SPEAKERS {
            return Err(I18nVoiceoverDubbingDeltaPatchError::LimitExceeded {
                kind: "protected_speaker_voices",
                count: self.protected_speaker_voices.len(),
                max: MAX_VOICEOVER_PROTECTED_SPEAKERS,
            });
        }
        for (speaker_id, voices) in &self.protected_speaker_voices {
            validate_voiceover_identifier("speaker_id", speaker_id, MAX_VOICEOVER_SPEAKER_ID_LEN)?;
            if voices.len() > MAX_VOICEOVER_PROTECTED_VOICES_PER_SPEAKER {
                return Err(I18nVoiceoverDubbingDeltaPatchError::LimitExceeded {
                    kind: "protected_voices_per_speaker",
                    count: voices.len(),
                    max: MAX_VOICEOVER_PROTECTED_VOICES_PER_SPEAKER,
                });
            }
            for actor_id in voices {
                validate_voiceover_identifier(
                    "voice_actor_id",
                    actor_id,
                    MAX_VOICEOVER_ACTOR_ID_LEN,
                )?;
            }
        }

        if self.cues.len() > MAX_VOICEOVER_CUES {
            return Err(I18nVoiceoverDubbingDeltaPatchError::LimitExceeded {
                kind: "cues",
                count: self.cues.len(),
                max: MAX_VOICEOVER_CUES,
            });
        }
        for (cue_id, entry) in &self.cues {
            entry.validate(cue_id, &self.budget_policy)?;
        }

        let computed = self.compute_digest();
        if computed != self.snapshot_digest_blake3 {
            return Err(
                I18nVoiceoverDubbingDeltaPatchError::SnapshotDigestMismatch {
                    expected_hex: encode_lower_hex(&self.snapshot_digest_blake3),
                    actual_hex: encode_lower_hex(&computed),
                },
            );
        }
        Ok(())
    }

    #[must_use]
    pub fn is_speaker_voice_protected(&self, speaker_id: &str, voice_actor_id: &str) -> bool {
        self.protected_speaker_voices
            .get(speaker_id)
            .is_some_and(|voices| voices.is_empty() || voices.contains(voice_actor_id))
    }

    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        self.validate()?;
        serialize_ron_canonical_into(self, out)
    }

    pub fn to_ron_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nVoiceoverDubbingDeltaPatchError> {
        check_serialized_size(raw.len())?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| I18nVoiceoverDubbingDeltaPatchError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        self.validate()?;
        write_snapshot_json(self, out);
        out.push('\n');
        check_serialized_size(out.len())
    }

    pub fn to_json_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, I18nVoiceoverDubbingDeltaPatchError> {
        check_serialized_size(raw.len())?;
        let value = StrictJsonParser::parse(raw)?;
        let parsed = parse_snapshot_json(&value)?;
        parsed.validate()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone)]
pub struct I18nVoiceoverDubbingSnapshotBuilder {
    workspace_id: String,
    master_locale: String,
    budget_policy: VoiceoverDubbingBudgetPolicy,
    locked_master_locales: BTreeSet<String>,
    protected_speaker_voices: BTreeMap<String, BTreeSet<String>>,
    cues: BTreeMap<String, VoiceoverDubbingCueEntry>,
}

impl I18nVoiceoverDubbingSnapshotBuilder {
    #[must_use]
    pub fn new(workspace_id: impl Into<String>) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            master_locale: String::from(DEFAULT_FALLBACK_LOCALE),
            budget_policy: VoiceoverDubbingBudgetPolicy::default(),
            locked_master_locales: BTreeSet::new(),
            protected_speaker_voices: BTreeMap::new(),
            cues: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn master_locale(mut self, locale: impl Into<String>) -> Self {
        self.master_locale = locale.into();
        self
    }

    #[must_use]
    pub fn budget_policy(mut self, policy: VoiceoverDubbingBudgetPolicy) -> Self {
        self.budget_policy = policy;
        self
    }

    #[must_use]
    pub fn lock_master_locale(mut self, locale: impl Into<String>) -> Self {
        self.locked_master_locales.insert(locale.into());
        self
    }

    #[must_use]
    pub fn protect_speaker_voice(
        mut self,
        speaker_id: impl Into<String>,
        voice_actor_id: impl Into<String>,
    ) -> Self {
        self.protected_speaker_voices
            .entry(speaker_id.into())
            .or_default()
            .insert(voice_actor_id.into());
        self
    }

    #[must_use]
    pub fn protect_speaker_all_voices(mut self, speaker_id: impl Into<String>) -> Self {
        self.protected_speaker_voices
            .insert(speaker_id.into(), BTreeSet::new());
        self
    }

    pub fn add_cue(
        mut self,
        cue: VoiceoverDubbingCueEntry,
    ) -> Result<Self, I18nVoiceoverDubbingDeltaPatchError> {
        if self.cues.contains_key(&cue.cue_id) {
            return Err(I18nVoiceoverDubbingDeltaPatchError::DuplicateCue { cue_id: cue.cue_id });
        }
        self.cues.insert(cue.cue_id.clone(), cue);
        Ok(self)
    }

    pub fn build(
        self,
    ) -> Result<I18nVoiceoverDubbingSnapshot, I18nVoiceoverDubbingDeltaPatchError> {
        let master_locale = validate_voiceover_locale(&self.master_locale)?;
        let mut locked_master_locales = BTreeSet::new();
        for locale in self.locked_master_locales {
            locked_master_locales.insert(validate_voiceover_locale(&locale)?);
        }
        let mut cues = BTreeMap::new();
        for (cue_id, mut entry) in self.cues {
            let mut normalized_tracks = BTreeMap::new();
            for (locale, track) in entry.tracks {
                let canonical = validate_voiceover_locale(&locale)?;
                normalized_tracks.insert(canonical, track);
            }
            entry.tracks = normalized_tracks;
            cues.insert(cue_id, entry);
        }
        let mut snapshot = I18nVoiceoverDubbingSnapshot {
            schema_version: I18N_VOICEOVER_DUBBING_DELTA_SCHEMA_VERSION,
            workspace_id: self.workspace_id,
            master_locale,
            budget_policy: self.budget_policy,
            locked_master_locales,
            protected_speaker_voices: self.protected_speaker_voices,
            cues,
            snapshot_digest_blake3: [0_u8; 32],
        };
        snapshot.recompute_digest();
        snapshot.validate()?;
        Ok(snapshot)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceoverLocaleChange {
    pub old_locale: String,
    pub new_locale: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceoverBudgetPolicyChange {
    pub old_policy: VoiceoverDubbingBudgetPolicy,
    pub new_policy: VoiceoverDubbingBudgetPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceoverStringChange {
    pub old_value: String,
    pub new_value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceoverDurationChange {
    pub old_ms: u32,
    pub new_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceoverTrackModification {
    pub old_track: VoiceoverTrackBinding,
    pub new_track: VoiceoverTrackBinding,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceoverDubbingCueDelta {
    pub scene_id_change: Option<VoiceoverStringChange>,
    pub speaker_id_change: Option<VoiceoverStringChange>,
    pub master_duration_change: Option<VoiceoverDurationChange>,
    pub added_tracks: BTreeMap<String, VoiceoverTrackBinding>,
    pub removed_tracks: BTreeMap<String, VoiceoverTrackBinding>,
    pub modified_tracks: BTreeMap<String, VoiceoverTrackModification>,
}

impl VoiceoverDubbingCueDelta {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.scene_id_change.is_none()
            && self.speaker_id_change.is_none()
            && self.master_duration_change.is_none()
            && self.added_tracks.is_empty()
            && self.removed_tracks.is_empty()
            && self.modified_tracks.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingDeltaPayload {
    pub master_locale_change: Option<VoiceoverLocaleChange>,
    pub budget_policy_change: Option<VoiceoverBudgetPolicyChange>,
    pub added_locked_master_locales: BTreeSet<String>,
    pub removed_locked_master_locales: BTreeSet<String>,
    pub added_protected_speaker_voices: BTreeMap<String, BTreeSet<String>>,
    pub removed_protected_speaker_voices: BTreeMap<String, BTreeSet<String>>,
    pub added_cues: BTreeMap<String, VoiceoverDubbingCueEntry>,
    pub removed_cues: BTreeMap<String, VoiceoverDubbingCueEntry>,
    pub modified_cues: BTreeMap<String, VoiceoverDubbingCueDelta>,
}

impl I18nVoiceoverDubbingDeltaPayload {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.master_locale_change.is_none()
            && self.budget_policy_change.is_none()
            && self.added_locked_master_locales.is_empty()
            && self.removed_locked_master_locales.is_empty()
            && self.added_protected_speaker_voices.is_empty()
            && self.removed_protected_speaker_voices.is_empty()
            && self.added_cues.is_empty()
            && self.removed_cues.is_empty()
            && self.modified_cues.is_empty()
    }

    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_VOICEOVER_DUBBING_DELTA_PAYLOAD_DIGEST_DOMAIN);
        match &self.master_locale_change {
            Some(change) => {
                hasher.update(&[1]);
                hash_str(&mut hasher, &change.old_locale);
                hash_str(&mut hasher, &change.new_locale);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        match &self.budget_policy_change {
            Some(change) => {
                hasher.update(&[1]);
                hash_budget_policy(&mut hasher, &change.old_policy);
                hash_budget_policy(&mut hasher, &change.new_policy);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hash_str_set(&mut hasher, &self.added_locked_master_locales);
        hash_str_set(&mut hasher, &self.removed_locked_master_locales);
        hash_protected_speaker_voices(&mut hasher, &self.added_protected_speaker_voices);
        hash_protected_speaker_voices(&mut hasher, &self.removed_protected_speaker_voices);

        hash_u64(&mut hasher, self.added_cues.len() as u64);
        for (cue_id, entry) in &self.added_cues {
            hash_str(&mut hasher, cue_id);
            hash_cue_entry(&mut hasher, entry);
        }

        hash_u64(&mut hasher, self.removed_cues.len() as u64);
        for (cue_id, entry) in &self.removed_cues {
            hash_str(&mut hasher, cue_id);
            hash_cue_entry(&mut hasher, entry);
        }

        hash_u64(&mut hasher, self.modified_cues.len() as u64);
        for (cue_id, delta) in &self.modified_cues {
            hash_str(&mut hasher, cue_id);
            hash_cue_delta(&mut hasher, delta);
        }

        *hasher.finalize().as_bytes()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingDeltaStats {
    pub master_locale_changed: bool,
    pub budget_policy_changed: bool,
    pub added_locked_master_locales: usize,
    pub removed_locked_master_locales: usize,
    pub added_protected_speakers: usize,
    pub removed_protected_speakers: usize,
    pub added_cues: usize,
    pub removed_cues: usize,
    pub modified_cues: usize,
    pub added_tracks: usize,
    pub removed_tracks: usize,
    pub modified_tracks: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingDeltaPatch {
    pub schema_version: u32,
    pub patch_id: String,
    pub workspace_id: String,
    #[serde(with = "hex32_serde")]
    pub base_snapshot_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_snapshot_digest_blake3: [u8; 32],
    pub payload: I18nVoiceoverDubbingDeltaPayload,
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl I18nVoiceoverDubbingDeltaPatch {
    #[must_use]
    pub fn compute_patch_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_VOICEOVER_DUBBING_DELTA_PATCH_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_str(&mut hasher, &self.patch_id);
        hash_str(&mut hasher, &self.workspace_id);
        hasher.update(&self.base_snapshot_digest_blake3);
        hasher.update(&self.target_snapshot_digest_blake3);
        hasher.update(&self.payload_digest_blake3);
        *hasher.finalize().as_bytes()
    }

    pub fn recompute_digests(&mut self) {
        self.payload_digest_blake3 = self.payload.compute_digest();
        self.patch_digest_blake3 = self.compute_patch_digest();
    }

    #[must_use]
    pub fn stats(&self) -> I18nVoiceoverDubbingDeltaStats {
        let mut added_tracks = 0_usize;
        let mut removed_tracks = 0_usize;
        let mut modified_tracks = 0_usize;
        for cue in self.payload.added_cues.values() {
            added_tracks += cue.tracks.len();
        }
        for cue in self.payload.removed_cues.values() {
            removed_tracks += cue.tracks.len();
        }
        for delta in self.payload.modified_cues.values() {
            added_tracks += delta.added_tracks.len();
            removed_tracks += delta.removed_tracks.len();
            modified_tracks += delta.modified_tracks.len();
        }
        I18nVoiceoverDubbingDeltaStats {
            master_locale_changed: self.payload.master_locale_change.is_some(),
            budget_policy_changed: self.payload.budget_policy_change.is_some(),
            added_locked_master_locales: self.payload.added_locked_master_locales.len(),
            removed_locked_master_locales: self.payload.removed_locked_master_locales.len(),
            added_protected_speakers: self.payload.added_protected_speaker_voices.len(),
            removed_protected_speakers: self.payload.removed_protected_speaker_voices.len(),
            added_cues: self.payload.added_cues.len(),
            removed_cues: self.payload.removed_cues.len(),
            modified_cues: self.payload.modified_cues.len(),
            added_tracks,
            removed_tracks,
            modified_tracks,
        }
    }

    pub fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        if self.schema_version != I18N_VOICEOVER_DUBBING_DELTA_SCHEMA_VERSION {
            return Err(
                I18nVoiceoverDubbingDeltaPatchError::UnsupportedSchemaVersion {
                    expected: I18N_VOICEOVER_DUBBING_DELTA_SCHEMA_VERSION,
                    actual: self.schema_version,
                },
            );
        }
        validate_voiceover_identifier("patch_id", &self.patch_id, MAX_VOICEOVER_PATCH_ID_LEN)?;
        validate_voiceover_identifier(
            "workspace_id",
            &self.workspace_id,
            MAX_VOICEOVER_WORKSPACE_ID_LEN,
        )?;
        if let Some(change) = &self.payload.master_locale_change {
            let old_norm = validate_voiceover_locale(&change.old_locale)?;
            let new_norm = validate_voiceover_locale(&change.new_locale)?;
            if old_norm != change.old_locale || new_norm != change.new_locale {
                return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidPayload {
                    reason: String::from("master_locale_change locales must be canonical"),
                });
            }
            if change.old_locale == change.new_locale {
                return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidPayload {
                    reason: String::from("master_locale_change old and new locales are identical"),
                });
            }
        }
        if let Some(change) = &self.payload.budget_policy_change {
            change.old_policy.validate()?;
            change.new_policy.validate()?;
            if change.old_policy == change.new_policy {
                return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidPayload {
                    reason: String::from("budget_policy_change old and new policies are identical"),
                });
            }
        }
        for locale in self
            .payload
            .added_locked_master_locales
            .iter()
            .chain(self.payload.removed_locked_master_locales.iter())
        {
            let norm = validate_voiceover_locale(locale)?;
            if norm != *locale {
                return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidLocale {
                    locale: locale.clone(),
                    reason: format!("locked locale must be canonical `{norm}`"),
                });
            }
        }
        if !self
            .payload
            .added_locked_master_locales
            .is_disjoint(&self.payload.removed_locked_master_locales)
        {
            return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidPayload {
                reason: String::from(
                    "added_locked_master_locales and removed_locked_master_locales overlap",
                ),
            });
        }

        for (cue_id, delta) in &self.payload.modified_cues {
            if delta.is_empty() {
                return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidPayload {
                    reason: format!("modified_cues[`{cue_id}`] is empty"),
                });
            }
            if self.payload.added_cues.contains_key(cue_id)
                || self.payload.removed_cues.contains_key(cue_id)
            {
                return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidPayload {
                    reason: format!("cue `{cue_id}` appears in multiple cue delta maps"),
                });
            }
        }
        for cue_id in self.payload.added_cues.keys() {
            if self.payload.removed_cues.contains_key(cue_id) {
                return Err(I18nVoiceoverDubbingDeltaPatchError::InvalidPayload {
                    reason: format!("cue `{cue_id}` appears in both added_cues and removed_cues"),
                });
            }
        }

        let computed_payload = self.payload.compute_digest();
        if computed_payload != self.payload_digest_blake3 {
            return Err(I18nVoiceoverDubbingDeltaPatchError::PayloadDigestMismatch {
                expected_hex: encode_lower_hex(&self.payload_digest_blake3),
                actual_hex: encode_lower_hex(&computed_payload),
            });
        }
        let computed_patch = self.compute_patch_digest();
        if computed_patch != self.patch_digest_blake3 {
            return Err(I18nVoiceoverDubbingDeltaPatchError::PatchDigestMismatch {
                expected_hex: encode_lower_hex(&self.patch_digest_blake3),
                actual_hex: encode_lower_hex(&computed_patch),
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        self.validate()?;
        serialize_ron_canonical_into(self, out)
    }

    pub fn to_ron_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nVoiceoverDubbingDeltaPatchError> {
        check_serialized_size(raw.len())?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| I18nVoiceoverDubbingDeltaPatchError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        self.validate()?;
        write_patch_json(self, out);
        out.push('\n');
        check_serialized_size(out.len())
    }

    pub fn to_json_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, I18nVoiceoverDubbingDeltaPatchError> {
        check_serialized_size(raw.len())?;
        let value = StrictJsonParser::parse(raw)?;
        let parsed = parse_patch_json(&value)?;
        parsed.validate()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingRollbackPlan {
    pub schema_version: u32,
    pub forward_patch_id: String,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest_blake3: [u8; 32],
    pub rollback_patch: I18nVoiceoverDubbingDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_plan_digest_blake3: [u8; 32],
}

impl I18nVoiceoverDubbingRollbackPlan {
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_VOICEOVER_DUBBING_DELTA_ROLLBACK_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_str(&mut hasher, &self.forward_patch_id);
        hasher.update(&self.forward_patch_digest_blake3);
        hasher.update(&self.rollback_patch.patch_digest_blake3);
        *hasher.finalize().as_bytes()
    }

    pub fn validate(&self) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        if self.schema_version != I18N_VOICEOVER_DUBBING_DELTA_SCHEMA_VERSION {
            return Err(
                I18nVoiceoverDubbingDeltaPatchError::UnsupportedSchemaVersion {
                    expected: I18N_VOICEOVER_DUBBING_DELTA_SCHEMA_VERSION,
                    actual: self.schema_version,
                },
            );
        }
        validate_voiceover_identifier(
            "forward_patch_id",
            &self.forward_patch_id,
            MAX_VOICEOVER_PATCH_ID_LEN,
        )?;
        self.rollback_patch.validate()?;
        let computed = self.compute_digest();
        if computed != self.rollback_plan_digest_blake3 {
            return Err(
                I18nVoiceoverDubbingDeltaPatchError::RollbackPlanDigestMismatch {
                    expected_hex: encode_lower_hex(&self.rollback_plan_digest_blake3),
                    actual_hex: encode_lower_hex(&computed),
                },
            );
        }
        Ok(())
    }

    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        self.validate()?;
        serialize_ron_canonical_into(self, out)
    }

    pub fn to_ron_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nVoiceoverDubbingDeltaPatchError> {
        check_serialized_size(raw.len())?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| I18nVoiceoverDubbingDeltaPatchError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        self.validate()?;
        write_rollback_plan_json(self, out);
        out.push('\n');
        check_serialized_size(out.len())
    }

    pub fn to_json_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, I18nVoiceoverDubbingDeltaPatchError> {
        check_serialized_size(raw.len())?;
        let value = StrictJsonParser::parse(raw)?;
        let parsed = parse_rollback_plan_json(&value)?;
        parsed.validate()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingApplyOptions {
    pub allow_locked_master_locale_mutation: bool,
    pub allow_protected_speaker_voice_mutation: bool,
    pub approval_token: Option<String>,
    pub required_approval_token: Option<String>,
}

impl I18nVoiceoverDubbingApplyOptions {
    #[must_use]
    pub fn strict() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_approval(
        mut self,
        allow_locked_master_locale_mutation: bool,
        allow_protected_speaker_voice_mutation: bool,
        approval_token: impl Into<String>,
    ) -> Self {
        self.allow_locked_master_locale_mutation = allow_locked_master_locale_mutation;
        self.allow_protected_speaker_voice_mutation = allow_protected_speaker_voice_mutation;
        self.approval_token = Some(approval_token.into());
        self
    }

    #[must_use]
    pub fn require_token(mut self, expected_token: impl Into<String>) -> Self {
        self.required_approval_token = Some(expected_token.into());
        self
    }

    fn verify_approval_token(&self) -> Result<(), String> {
        let Some(token) = self.approval_token.as_deref() else {
            return Err(String::from("missing explicit approval_token"));
        };
        if let Err(err) = validate_voiceover_approval_token(token) {
            return Err(err.to_string());
        }
        if let Some(expected) = self.required_approval_token.as_deref() {
            if let Err(err) = validate_voiceover_approval_token(expected) {
                return Err(format!("invalid required_approval_token: {err}"));
            }
            if token != expected {
                return Err(String::from(
                    "approval_token does not match required_approval_token",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum I18nVoiceoverDubbingIssueCode {
    SnapshotInvalid,
    PatchInvalid,
    WorkspaceMismatch,
    BaseDigestMismatch,
    TargetDigestMismatch,
    LockedMasterLocaleMutationDenied,
    ProtectedSpeakerVoiceMutationDenied,
    LipSyncToleranceExceeded,
    DurationBudgetExceeded,
    CompressionRatioOutOfRange,
    InvalidTrackBinding,
    PatchApplicationError,
}

impl I18nVoiceoverDubbingIssueCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SnapshotInvalid => "SnapshotInvalid",
            Self::PatchInvalid => "PatchInvalid",
            Self::WorkspaceMismatch => "WorkspaceMismatch",
            Self::BaseDigestMismatch => "BaseDigestMismatch",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::LockedMasterLocaleMutationDenied => "LockedMasterLocaleMutationDenied",
            Self::ProtectedSpeakerVoiceMutationDenied => "ProtectedSpeakerVoiceMutationDenied",
            Self::LipSyncToleranceExceeded => "LipSyncToleranceExceeded",
            Self::DurationBudgetExceeded => "DurationBudgetExceeded",
            Self::CompressionRatioOutOfRange => "CompressionRatioOutOfRange",
            Self::InvalidTrackBinding => "InvalidTrackBinding",
            Self::PatchApplicationError => "PatchApplicationError",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingIssue {
    pub code: I18nVoiceoverDubbingIssueCode,
    pub cue_id: Option<String>,
    pub locale: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum I18nVoiceoverDubbingPreflightStatus {
    Ready,
    AlreadyApplied,
    Blocked,
}

impl I18nVoiceoverDubbingPreflightStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "Ready",
            Self::AlreadyApplied => "AlreadyApplied",
            Self::Blocked => "Blocked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingPreflightReport {
    pub status: I18nVoiceoverDubbingPreflightStatus,
    pub patch_id: String,
    pub workspace_id: String,
    pub stats: I18nVoiceoverDubbingDeltaStats,
    pub touched_locked_master_locales: Vec<String>,
    pub touched_protected_speaker_voices: Vec<String>,
    pub issues: Vec<I18nVoiceoverDubbingIssue>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl I18nVoiceoverDubbingPreflightReport {
    #[must_use]
    pub fn is_ready(&self) -> bool {
        matches!(
            self.status,
            I18nVoiceoverDubbingPreflightStatus::Ready
                | I18nVoiceoverDubbingPreflightStatus::AlreadyApplied
        )
    }

    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        serialize_ron_canonical_into(self, out)
    }

    pub fn to_ron_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        write_preflight_report_json(self, out);
        out.push('\n');
        check_serialized_size(out.len())
    }

    pub fn to_json_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum I18nVoiceoverDubbingApplyStatus {
    Applied,
    AlreadyApplied,
}

impl I18nVoiceoverDubbingApplyStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "Applied",
            Self::AlreadyApplied => "AlreadyApplied",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingApplyOutcome {
    pub status: I18nVoiceoverDubbingApplyStatus,
    pub patch_id: String,
    #[serde(with = "hex32_serde")]
    pub before_snapshot_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub after_snapshot_digest_blake3: [u8; 32],
    pub stats: I18nVoiceoverDubbingDeltaStats,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingDiagnosticReport {
    pub is_applicable: bool,
    pub already_applied: bool,
    pub patch_id: String,
    pub workspace_id: String,
    pub stats: I18nVoiceoverDubbingDeltaStats,
    pub touched_locked_master_locales: Vec<String>,
    pub touched_protected_speaker_voices: Vec<String>,
    pub issues: Vec<I18nVoiceoverDubbingIssue>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl I18nVoiceoverDubbingDiagnosticReport {
    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        serialize_ron_canonical_into(self, out)
    }

    pub fn to_ron_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        write_diagnostic_report_json(self, out);
        out.push('\n');
        check_serialized_size(out.len())
    }

    pub fn to_json_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingVerificationReport {
    pub verified: bool,
    pub patch_id: String,
    pub workspace_id: String,
    #[serde(with = "hex32_serde")]
    pub expected_target_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub actual_current_digest_blake3: [u8; 32],
    pub issues: Vec<I18nVoiceoverDubbingIssue>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl I18nVoiceoverDubbingVerificationReport {
    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        serialize_ron_canonical_into(self, out)
    }

    pub fn to_ron_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        write_verification_report_json(self, out);
        out.push('\n');
        check_serialized_size(out.len())
    }

    pub fn to_json_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum I18nVoiceoverDubbingConflictKind {
    WorkspaceMismatch,
    BaseDigestMismatch,
    DuplicatePatchId,
    MasterLocaleConflict,
    BudgetPolicyConflict,
    LockedMasterLocalePolicyConflict,
    ProtectedSpeakerVoicePolicyConflict,
    CueLifecycleConflict,
    CueMetadataConflict,
    TrackLocaleConflict,
}

impl I18nVoiceoverDubbingConflictKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceMismatch => "WorkspaceMismatch",
            Self::BaseDigestMismatch => "BaseDigestMismatch",
            Self::DuplicatePatchId => "DuplicatePatchId",
            Self::MasterLocaleConflict => "MasterLocaleConflict",
            Self::BudgetPolicyConflict => "BudgetPolicyConflict",
            Self::LockedMasterLocalePolicyConflict => "LockedMasterLocalePolicyConflict",
            Self::ProtectedSpeakerVoicePolicyConflict => "ProtectedSpeakerVoicePolicyConflict",
            Self::CueLifecycleConflict => "CueLifecycleConflict",
            Self::CueMetadataConflict => "CueMetadataConflict",
            Self::TrackLocaleConflict => "TrackLocaleConflict",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingConflict {
    pub kind: I18nVoiceoverDubbingConflictKind,
    pub patch_a_id: String,
    pub patch_b_id: String,
    pub cue_id: Option<String>,
    pub locale: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVoiceoverDubbingConflictReport {
    pub has_conflicts: bool,
    pub patch_count: usize,
    pub conflicts: Vec<I18nVoiceoverDubbingConflict>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl I18nVoiceoverDubbingConflictReport {
    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        serialize_ron_canonical_into(self, out)
    }

    pub fn to_ron_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        write_conflict_report_json(self, out);
        out.push('\n');
        check_serialized_size(out.len())
    }

    pub fn to_json_canonical(&self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }
}

pub fn plan_i18n_voiceover_dubbing_delta(
    patch_id: &str,
    base: &I18nVoiceoverDubbingSnapshot,
    target: &I18nVoiceoverDubbingSnapshot,
) -> Result<I18nVoiceoverDubbingDeltaPatch, I18nVoiceoverDubbingDeltaPatchError> {
    let valid_patch_id =
        validate_voiceover_identifier("patch_id", patch_id, MAX_VOICEOVER_PATCH_ID_LEN)?;
    base.validate()?;
    target.validate()?;
    if base.workspace_id != target.workspace_id {
        return Err(I18nVoiceoverDubbingDeltaPatchError::WorkspaceMismatch {
            expected: base.workspace_id.clone(),
            actual: target.workspace_id.clone(),
        });
    }

    let master_locale_change = if base.master_locale != target.master_locale {
        Some(VoiceoverLocaleChange {
            old_locale: base.master_locale.clone(),
            new_locale: target.master_locale.clone(),
        })
    } else {
        None
    };

    let budget_policy_change = if base.budget_policy != target.budget_policy {
        Some(VoiceoverBudgetPolicyChange {
            old_policy: base.budget_policy,
            new_policy: target.budget_policy,
        })
    } else {
        None
    };

    let added_locked_master_locales: BTreeSet<String> = target
        .locked_master_locales
        .difference(&base.locked_master_locales)
        .cloned()
        .collect();
    let removed_locked_master_locales: BTreeSet<String> = base
        .locked_master_locales
        .difference(&target.locked_master_locales)
        .cloned()
        .collect();

    let mut added_protected_speaker_voices = BTreeMap::new();
    let mut removed_protected_speaker_voices = BTreeMap::new();
    let all_protected_speakers: BTreeSet<&String> = base
        .protected_speaker_voices
        .keys()
        .chain(target.protected_speaker_voices.keys())
        .collect();
    for speaker_id in all_protected_speakers {
        let old_set = base.protected_speaker_voices.get(speaker_id);
        let new_set = target.protected_speaker_voices.get(speaker_id);
        if old_set != new_set {
            if let Some(old_voices) = old_set {
                removed_protected_speaker_voices.insert(speaker_id.clone(), old_voices.clone());
            }
            if let Some(new_voices) = new_set {
                added_protected_speaker_voices.insert(speaker_id.clone(), new_voices.clone());
            }
        }
    }

    let mut added_cues = BTreeMap::new();
    let mut removed_cues = BTreeMap::new();
    let mut modified_cues = BTreeMap::new();

    for (cue_id, base_cue) in &base.cues {
        match target.cues.get(cue_id) {
            None => {
                removed_cues.insert(cue_id.clone(), base_cue.clone());
            }
            Some(target_cue) => {
                if base_cue != target_cue {
                    let delta = diff_cue_entry(base_cue, target_cue);
                    if !delta.is_empty() {
                        modified_cues.insert(cue_id.clone(), delta);
                    }
                }
            }
        }
    }
    for (cue_id, target_cue) in &target.cues {
        if !base.cues.contains_key(cue_id) {
            added_cues.insert(cue_id.clone(), target_cue.clone());
        }
    }

    let payload = I18nVoiceoverDubbingDeltaPayload {
        master_locale_change,
        budget_policy_change,
        added_locked_master_locales,
        removed_locked_master_locales,
        added_protected_speaker_voices,
        removed_protected_speaker_voices,
        added_cues,
        removed_cues,
        modified_cues,
    };

    let mut patch = I18nVoiceoverDubbingDeltaPatch {
        schema_version: I18N_VOICEOVER_DUBBING_DELTA_SCHEMA_VERSION,
        patch_id: valid_patch_id,
        workspace_id: base.workspace_id.clone(),
        base_snapshot_digest_blake3: base.snapshot_digest_blake3,
        target_snapshot_digest_blake3: target.snapshot_digest_blake3,
        payload,
        payload_digest_blake3: [0_u8; 32],
        patch_digest_blake3: [0_u8; 32],
    };
    patch.recompute_digests();
    patch.validate()?;
    Ok(patch)
}

pub fn build_i18n_voiceover_dubbing_rollback_plan(
    forward_patch: &I18nVoiceoverDubbingDeltaPatch,
    rollback_patch_id: &str,
    base: &I18nVoiceoverDubbingSnapshot,
    target: &I18nVoiceoverDubbingSnapshot,
) -> Result<I18nVoiceoverDubbingRollbackPlan, I18nVoiceoverDubbingDeltaPatchError> {
    forward_patch.validate()?;
    let rollback_patch = plan_i18n_voiceover_dubbing_delta(rollback_patch_id, target, base)?;
    let mut plan = I18nVoiceoverDubbingRollbackPlan {
        schema_version: I18N_VOICEOVER_DUBBING_DELTA_SCHEMA_VERSION,
        forward_patch_id: forward_patch.patch_id.clone(),
        forward_patch_digest_blake3: forward_patch.patch_digest_blake3,
        rollback_patch,
        rollback_plan_digest_blake3: [0_u8; 32],
    };
    plan.rollback_plan_digest_blake3 = plan.compute_digest();
    plan.validate()?;
    Ok(plan)
}

pub fn plan_i18n_voiceover_dubbing_delta_with_rollback(
    patch_id: &str,
    rollback_patch_id: &str,
    base: &I18nVoiceoverDubbingSnapshot,
    target: &I18nVoiceoverDubbingSnapshot,
) -> Result<
    (
        I18nVoiceoverDubbingDeltaPatch,
        I18nVoiceoverDubbingRollbackPlan,
    ),
    I18nVoiceoverDubbingDeltaPatchError,
> {
    let forward = plan_i18n_voiceover_dubbing_delta(patch_id, base, target)?;
    let rollback =
        build_i18n_voiceover_dubbing_rollback_plan(&forward, rollback_patch_id, base, target)?;
    Ok((forward, rollback))
}

pub fn detect_i18n_voiceover_dubbing_patch_conflicts(
    patches: &[I18nVoiceoverDubbingDeltaPatch],
) -> Result<I18nVoiceoverDubbingConflictReport, I18nVoiceoverDubbingDeltaPatchError> {
    for patch in patches {
        patch.validate()?;
    }

    let mut conflicts = Vec::new();
    for i in 0..patches.len() {
        for j in (i + 1)..patches.len() {
            let a = &patches[i];
            let b = &patches[j];
            if a.patch_id == b.patch_id {
                conflicts.push(I18nVoiceoverDubbingConflict {
                    kind: I18nVoiceoverDubbingConflictKind::DuplicatePatchId,
                    patch_a_id: a.patch_id.clone(),
                    patch_b_id: b.patch_id.clone(),
                    cue_id: None,
                    locale: None,
                    detail: format!("duplicate patch_id `{}`", a.patch_id),
                });
            }
            if a.workspace_id != b.workspace_id {
                conflicts.push(I18nVoiceoverDubbingConflict {
                    kind: I18nVoiceoverDubbingConflictKind::WorkspaceMismatch,
                    patch_a_id: a.patch_id.clone(),
                    patch_b_id: b.patch_id.clone(),
                    cue_id: None,
                    locale: None,
                    detail: format!(
                        "workspace mismatch: `{}` vs `{}`",
                        a.workspace_id, b.workspace_id
                    ),
                });
            }
            if a.base_snapshot_digest_blake3 != b.base_snapshot_digest_blake3 {
                conflicts.push(I18nVoiceoverDubbingConflict {
                    kind: I18nVoiceoverDubbingConflictKind::BaseDigestMismatch,
                    patch_a_id: a.patch_id.clone(),
                    patch_b_id: b.patch_id.clone(),
                    cue_id: None,
                    locale: None,
                    detail: String::from("patches target different base snapshots"),
                });
            }
            if a.payload.master_locale_change.is_some() && b.payload.master_locale_change.is_some()
            {
                conflicts.push(I18nVoiceoverDubbingConflict {
                    kind: I18nVoiceoverDubbingConflictKind::MasterLocaleConflict,
                    patch_a_id: a.patch_id.clone(),
                    patch_b_id: b.patch_id.clone(),
                    cue_id: None,
                    locale: None,
                    detail: String::from("both patches modify master_locale"),
                });
            }
            if a.payload.budget_policy_change.is_some() && b.payload.budget_policy_change.is_some()
            {
                conflicts.push(I18nVoiceoverDubbingConflict {
                    kind: I18nVoiceoverDubbingConflictKind::BudgetPolicyConflict,
                    patch_a_id: a.patch_id.clone(),
                    patch_b_id: b.patch_id.clone(),
                    cue_id: None,
                    locale: None,
                    detail: String::from("both patches modify budget_policy"),
                });
            }

            let a_locked: BTreeSet<&String> = a
                .payload
                .added_locked_master_locales
                .iter()
                .chain(a.payload.removed_locked_master_locales.iter())
                .collect();
            let b_locked: BTreeSet<&String> = b
                .payload
                .added_locked_master_locales
                .iter()
                .chain(b.payload.removed_locked_master_locales.iter())
                .collect();
            for locale in a_locked.intersection(&b_locked) {
                conflicts.push(I18nVoiceoverDubbingConflict {
                    kind: I18nVoiceoverDubbingConflictKind::LockedMasterLocalePolicyConflict,
                    patch_a_id: a.patch_id.clone(),
                    patch_b_id: b.patch_id.clone(),
                    cue_id: None,
                    locale: Some((*locale).clone()),
                    detail: format!("both patches mutate locked_master_locales for `{locale}`"),
                });
            }

            let a_prot: BTreeSet<&String> = a
                .payload
                .added_protected_speaker_voices
                .keys()
                .chain(a.payload.removed_protected_speaker_voices.keys())
                .collect();
            let b_prot: BTreeSet<&String> = b
                .payload
                .added_protected_speaker_voices
                .keys()
                .chain(b.payload.removed_protected_speaker_voices.keys())
                .collect();
            for speaker_id in a_prot.intersection(&b_prot) {
                conflicts.push(I18nVoiceoverDubbingConflict {
                    kind: I18nVoiceoverDubbingConflictKind::ProtectedSpeakerVoicePolicyConflict,
                    patch_a_id: a.patch_id.clone(),
                    patch_b_id: b.patch_id.clone(),
                    cue_id: None,
                    locale: None,
                    detail: format!(
                        "both patches mutate protected_speaker_voices for speaker `{speaker_id}`"
                    ),
                });
            }

            let a_cues = touched_cue_ids(&a.payload);
            let b_cues = touched_cue_ids(&b.payload);
            for cue_id in a_cues.intersection(&b_cues) {
                let a_added = a.payload.added_cues.contains_key(*cue_id);
                let b_added = b.payload.added_cues.contains_key(*cue_id);
                let a_removed = a.payload.removed_cues.contains_key(*cue_id);
                let b_removed = b.payload.removed_cues.contains_key(*cue_id);
                if a_added || b_added || a_removed || b_removed {
                    conflicts.push(I18nVoiceoverDubbingConflict {
                        kind: I18nVoiceoverDubbingConflictKind::CueLifecycleConflict,
                        patch_a_id: a.patch_id.clone(),
                        patch_b_id: b.patch_id.clone(),
                        cue_id: Some((*cue_id).clone()),
                        locale: None,
                        detail: format!("conflicting cue lifecycle mutations on `{cue_id}`"),
                    });
                    continue;
                }
                if let (Some(delta_a), Some(delta_b)) = (
                    a.payload.modified_cues.get(*cue_id),
                    b.payload.modified_cues.get(*cue_id),
                ) {
                    if (delta_a.scene_id_change.is_some() && delta_b.scene_id_change.is_some())
                        || (delta_a.speaker_id_change.is_some()
                            && delta_b.speaker_id_change.is_some())
                        || (delta_a.master_duration_change.is_some()
                            && delta_b.master_duration_change.is_some())
                    {
                        conflicts.push(I18nVoiceoverDubbingConflict {
                            kind: I18nVoiceoverDubbingConflictKind::CueMetadataConflict,
                            patch_a_id: a.patch_id.clone(),
                            patch_b_id: b.patch_id.clone(),
                            cue_id: Some((*cue_id).clone()),
                            locale: None,
                            detail: format!("both patches modify metadata on cue `{cue_id}`"),
                        });
                    }
                    let locales_a = touched_track_locales(delta_a);
                    let locales_b = touched_track_locales(delta_b);
                    for locale in locales_a.intersection(&locales_b) {
                        conflicts.push(I18nVoiceoverDubbingConflict {
                            kind: I18nVoiceoverDubbingConflictKind::TrackLocaleConflict,
                            patch_a_id: a.patch_id.clone(),
                            patch_b_id: b.patch_id.clone(),
                            cue_id: Some((*cue_id).clone()),
                            locale: Some((*locale).clone()),
                            detail: format!(
                                "both patches mutate track `{locale}` on cue `{cue_id}`"
                            ),
                        });
                    }
                }
            }
        }
    }

    let report_digest_blake3 = compute_conflict_report_digest(patches.len(), &conflicts);
    Ok(I18nVoiceoverDubbingConflictReport {
        has_conflicts: !conflicts.is_empty(),
        patch_count: patches.len(),
        conflicts,
        report_digest_blake3,
    })
}

pub fn preflight_i18n_voiceover_dubbing_delta(
    snapshot: &I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
) -> I18nVoiceoverDubbingPreflightReport {
    preflight_i18n_voiceover_dubbing_delta_with_options(
        snapshot,
        patch,
        &I18nVoiceoverDubbingApplyOptions::strict(),
    )
}

pub fn preflight_i18n_voiceover_dubbing_delta_with_options(
    snapshot: &I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
    options: &I18nVoiceoverDubbingApplyOptions,
) -> I18nVoiceoverDubbingPreflightReport {
    let mut issues = Vec::new();
    let stats = patch.stats();

    if let Err(err) = snapshot.validate() {
        issues.push(I18nVoiceoverDubbingIssue {
            code: I18nVoiceoverDubbingIssueCode::SnapshotInvalid,
            cue_id: None,
            locale: None,
            message: err.to_string(),
        });
    }
    if let Err(err) = patch.validate() {
        issues.push(I18nVoiceoverDubbingIssue {
            code: I18nVoiceoverDubbingIssueCode::PatchInvalid,
            cue_id: None,
            locale: None,
            message: err.to_string(),
        });
    }
    if snapshot.workspace_id != patch.workspace_id {
        issues.push(I18nVoiceoverDubbingIssue {
            code: I18nVoiceoverDubbingIssueCode::WorkspaceMismatch,
            cue_id: None,
            locale: None,
            message: format!(
                "workspace_id mismatch: snapshot `{}`, patch `{}`",
                snapshot.workspace_id, patch.workspace_id
            ),
        });
    }

    let touched_locked_master_locales = collect_touched_locked_master_locales(snapshot, patch);
    let touched_protected_speaker_voices =
        collect_touched_protected_speaker_voices(snapshot, patch);

    if issues.is_empty() && snapshot.snapshot_digest_blake3 == patch.target_snapshot_digest_blake3 {
        let status = I18nVoiceoverDubbingPreflightStatus::AlreadyApplied;
        let report_digest_blake3 = compute_preflight_digest(
            status,
            &patch.patch_id,
            &patch.workspace_id,
            &touched_locked_master_locales,
            &touched_protected_speaker_voices,
            &issues,
        );
        return I18nVoiceoverDubbingPreflightReport {
            status,
            patch_id: patch.patch_id.clone(),
            workspace_id: patch.workspace_id.clone(),
            stats,
            touched_locked_master_locales,
            touched_protected_speaker_voices,
            issues,
            report_digest_blake3,
        };
    }

    if issues.is_empty() && snapshot.snapshot_digest_blake3 != patch.base_snapshot_digest_blake3 {
        issues.push(I18nVoiceoverDubbingIssue {
            code: I18nVoiceoverDubbingIssueCode::BaseDigestMismatch,
            cue_id: None,
            locale: None,
            message: format!(
                "base snapshot digest mismatch: expected `{}`, found `{}`",
                encode_lower_hex(&patch.base_snapshot_digest_blake3),
                encode_lower_hex(&snapshot.snapshot_digest_blake3),
            ),
        });
    }

    if !touched_locked_master_locales.is_empty() {
        if !options.allow_locked_master_locale_mutation {
            issues.push(I18nVoiceoverDubbingIssue {
                code: I18nVoiceoverDubbingIssueCode::LockedMasterLocaleMutationDenied,
                cue_id: None,
                locale: touched_locked_master_locales.first().cloned(),
                message: format!(
                    "mutation of locked master locales [{}] requires allow_locked_master_locale_mutation",
                    touched_locked_master_locales.join(", ")
                ),
            });
        } else if let Err(reason) = options.verify_approval_token() {
            issues.push(I18nVoiceoverDubbingIssue {
                code: I18nVoiceoverDubbingIssueCode::LockedMasterLocaleMutationDenied,
                cue_id: None,
                locale: touched_locked_master_locales.first().cloned(),
                message: format!(
                    "mutation of locked master locales [{}] denied: {reason}",
                    touched_locked_master_locales.join(", ")
                ),
            });
        }
    }

    if !touched_protected_speaker_voices.is_empty() {
        if !options.allow_protected_speaker_voice_mutation {
            issues.push(I18nVoiceoverDubbingIssue {
                code: I18nVoiceoverDubbingIssueCode::ProtectedSpeakerVoiceMutationDenied,
                cue_id: None,
                locale: None,
                message: format!(
                    "mutation of protected speaker voices [{}] requires allow_protected_speaker_voice_mutation",
                    touched_protected_speaker_voices.join(", ")
                ),
            });
        } else if let Err(reason) = options.verify_approval_token() {
            issues.push(I18nVoiceoverDubbingIssue {
                code: I18nVoiceoverDubbingIssueCode::ProtectedSpeakerVoiceMutationDenied,
                cue_id: None,
                locale: None,
                message: format!(
                    "mutation of protected speaker voices [{}] denied: {reason}",
                    touched_protected_speaker_voices.join(", ")
                ),
            });
        }
    }

    if issues.is_empty()
        && let Err(err) = simulate_apply_patch(snapshot, patch)
    {
        issues.push(issue_from_error(&err));
    }

    let status = if issues.is_empty() {
        I18nVoiceoverDubbingPreflightStatus::Ready
    } else {
        I18nVoiceoverDubbingPreflightStatus::Blocked
    };
    let report_digest_blake3 = compute_preflight_digest(
        status,
        &patch.patch_id,
        &patch.workspace_id,
        &touched_locked_master_locales,
        &touched_protected_speaker_voices,
        &issues,
    );
    I18nVoiceoverDubbingPreflightReport {
        status,
        patch_id: patch.patch_id.clone(),
        workspace_id: patch.workspace_id.clone(),
        stats,
        touched_locked_master_locales,
        touched_protected_speaker_voices,
        issues,
        report_digest_blake3,
    }
}

pub fn diagnose_i18n_voiceover_dubbing_delta(
    snapshot: &I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
) -> I18nVoiceoverDubbingDiagnosticReport {
    diagnose_i18n_voiceover_dubbing_delta_with_options(
        snapshot,
        patch,
        &I18nVoiceoverDubbingApplyOptions::strict(),
    )
}

pub fn diagnose_i18n_voiceover_dubbing_delta_with_options(
    snapshot: &I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
    options: &I18nVoiceoverDubbingApplyOptions,
) -> I18nVoiceoverDubbingDiagnosticReport {
    let preflight = preflight_i18n_voiceover_dubbing_delta_with_options(snapshot, patch, options);
    let already_applied = preflight.status == I18nVoiceoverDubbingPreflightStatus::AlreadyApplied;
    let is_applicable = preflight.is_ready();
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_VOICEOVER_DUBBING_DIAGNOSTIC_DIGEST_DOMAIN);
    hasher.update(&[u8::from(is_applicable), u8::from(already_applied)]);
    hasher.update(&preflight.report_digest_blake3);
    let report_digest_blake3 = *hasher.finalize().as_bytes();
    I18nVoiceoverDubbingDiagnosticReport {
        is_applicable,
        already_applied,
        patch_id: preflight.patch_id,
        workspace_id: preflight.workspace_id,
        stats: preflight.stats,
        touched_locked_master_locales: preflight.touched_locked_master_locales,
        touched_protected_speaker_voices: preflight.touched_protected_speaker_voices,
        issues: preflight.issues,
        report_digest_blake3,
    }
}

pub fn apply_i18n_voiceover_dubbing_delta(
    snapshot: &mut I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
) -> Result<I18nVoiceoverDubbingApplyOutcome, I18nVoiceoverDubbingDeltaPatchError> {
    apply_i18n_voiceover_dubbing_delta_with_options(
        snapshot,
        patch,
        &I18nVoiceoverDubbingApplyOptions::strict(),
    )
}

pub fn apply_i18n_voiceover_dubbing_delta_with_options(
    snapshot: &mut I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
    options: &I18nVoiceoverDubbingApplyOptions,
) -> Result<I18nVoiceoverDubbingApplyOutcome, I18nVoiceoverDubbingDeltaPatchError> {
    snapshot.validate()?;
    patch.validate()?;
    if snapshot.workspace_id != patch.workspace_id {
        return Err(I18nVoiceoverDubbingDeltaPatchError::WorkspaceMismatch {
            expected: snapshot.workspace_id.clone(),
            actual: patch.workspace_id.clone(),
        });
    }

    let before_digest = snapshot.snapshot_digest_blake3;
    if before_digest == patch.target_snapshot_digest_blake3 {
        return Ok(I18nVoiceoverDubbingApplyOutcome {
            status: I18nVoiceoverDubbingApplyStatus::AlreadyApplied,
            patch_id: patch.patch_id.clone(),
            before_snapshot_digest_blake3: before_digest,
            after_snapshot_digest_blake3: before_digest,
            stats: patch.stats(),
        });
    }

    if before_digest != patch.base_snapshot_digest_blake3 {
        return Err(I18nVoiceoverDubbingDeltaPatchError::BaseDigestMismatch {
            expected_hex: encode_lower_hex(&patch.base_snapshot_digest_blake3),
            actual_hex: encode_lower_hex(&before_digest),
        });
    }

    enforce_policy_gates(snapshot, patch, options)?;
    let next_snapshot = simulate_apply_patch(snapshot, patch)?;
    let after_digest = next_snapshot.snapshot_digest_blake3;
    *snapshot = next_snapshot;

    Ok(I18nVoiceoverDubbingApplyOutcome {
        status: I18nVoiceoverDubbingApplyStatus::Applied,
        patch_id: patch.patch_id.clone(),
        before_snapshot_digest_blake3: before_digest,
        after_snapshot_digest_blake3: after_digest,
        stats: patch.stats(),
    })
}

pub fn apply_i18n_voiceover_dubbing_delta_cloned(
    snapshot: &I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
) -> Result<
    (
        I18nVoiceoverDubbingSnapshot,
        I18nVoiceoverDubbingApplyOutcome,
    ),
    I18nVoiceoverDubbingDeltaPatchError,
> {
    apply_i18n_voiceover_dubbing_delta_cloned_with_options(
        snapshot,
        patch,
        &I18nVoiceoverDubbingApplyOptions::strict(),
    )
}

pub fn apply_i18n_voiceover_dubbing_delta_cloned_with_options(
    snapshot: &I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
    options: &I18nVoiceoverDubbingApplyOptions,
) -> Result<
    (
        I18nVoiceoverDubbingSnapshot,
        I18nVoiceoverDubbingApplyOutcome,
    ),
    I18nVoiceoverDubbingDeltaPatchError,
> {
    let mut cloned = snapshot.clone();
    let outcome = apply_i18n_voiceover_dubbing_delta_with_options(&mut cloned, patch, options)?;
    Ok((cloned, outcome))
}

pub fn apply_i18n_voiceover_dubbing_delta_rollback(
    snapshot: &mut I18nVoiceoverDubbingSnapshot,
    rollback_plan: &I18nVoiceoverDubbingRollbackPlan,
) -> Result<I18nVoiceoverDubbingApplyOutcome, I18nVoiceoverDubbingDeltaPatchError> {
    apply_i18n_voiceover_dubbing_delta_rollback_with_options(
        snapshot,
        rollback_plan,
        &I18nVoiceoverDubbingApplyOptions::strict(),
    )
}

pub fn apply_i18n_voiceover_dubbing_delta_rollback_with_options(
    snapshot: &mut I18nVoiceoverDubbingSnapshot,
    rollback_plan: &I18nVoiceoverDubbingRollbackPlan,
    options: &I18nVoiceoverDubbingApplyOptions,
) -> Result<I18nVoiceoverDubbingApplyOutcome, I18nVoiceoverDubbingDeltaPatchError> {
    rollback_plan.validate()?;
    apply_i18n_voiceover_dubbing_delta_with_options(
        snapshot,
        &rollback_plan.rollback_patch,
        options,
    )
}

pub fn apply_i18n_voiceover_dubbing_delta_rollback_cloned(
    snapshot: &I18nVoiceoverDubbingSnapshot,
    rollback_plan: &I18nVoiceoverDubbingRollbackPlan,
) -> Result<
    (
        I18nVoiceoverDubbingSnapshot,
        I18nVoiceoverDubbingApplyOutcome,
    ),
    I18nVoiceoverDubbingDeltaPatchError,
> {
    apply_i18n_voiceover_dubbing_delta_rollback_cloned_with_options(
        snapshot,
        rollback_plan,
        &I18nVoiceoverDubbingApplyOptions::strict(),
    )
}

pub fn apply_i18n_voiceover_dubbing_delta_rollback_cloned_with_options(
    snapshot: &I18nVoiceoverDubbingSnapshot,
    rollback_plan: &I18nVoiceoverDubbingRollbackPlan,
    options: &I18nVoiceoverDubbingApplyOptions,
) -> Result<
    (
        I18nVoiceoverDubbingSnapshot,
        I18nVoiceoverDubbingApplyOutcome,
    ),
    I18nVoiceoverDubbingDeltaPatchError,
> {
    let mut cloned = snapshot.clone();
    let outcome = apply_i18n_voiceover_dubbing_delta_rollback_with_options(
        &mut cloned,
        rollback_plan,
        options,
    )?;
    Ok((cloned, outcome))
}

pub fn verify_i18n_voiceover_dubbing_delta(
    base: &I18nVoiceoverDubbingSnapshot,
    current: &I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
) -> I18nVoiceoverDubbingVerificationReport {
    verify_i18n_voiceover_dubbing_delta_with_options(
        base,
        current,
        patch,
        &I18nVoiceoverDubbingApplyOptions::strict(),
    )
}

pub fn verify_i18n_voiceover_dubbing_delta_with_options(
    base: &I18nVoiceoverDubbingSnapshot,
    current: &I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
    options: &I18nVoiceoverDubbingApplyOptions,
) -> I18nVoiceoverDubbingVerificationReport {
    let mut issues = Vec::new();
    if let Err(err) = base.validate() {
        issues.push(I18nVoiceoverDubbingIssue {
            code: I18nVoiceoverDubbingIssueCode::SnapshotInvalid,
            cue_id: None,
            locale: None,
            message: format!("base snapshot invalid: {err}"),
        });
    }
    if let Err(err) = current.validate() {
        issues.push(I18nVoiceoverDubbingIssue {
            code: I18nVoiceoverDubbingIssueCode::SnapshotInvalid,
            cue_id: None,
            locale: None,
            message: format!("current snapshot invalid: {err}"),
        });
    }
    if let Err(err) = patch.validate() {
        issues.push(I18nVoiceoverDubbingIssue {
            code: I18nVoiceoverDubbingIssueCode::PatchInvalid,
            cue_id: None,
            locale: None,
            message: err.to_string(),
        });
    }

    if issues.is_empty() {
        match apply_i18n_voiceover_dubbing_delta_cloned_with_options(base, patch, options) {
            Ok((expected_target, _)) => {
                if expected_target != *current {
                    issues.push(I18nVoiceoverDubbingIssue {
                        code: I18nVoiceoverDubbingIssueCode::TargetDigestMismatch,
                        cue_id: None,
                        locale: None,
                        message: format!(
                            "current snapshot digest `{}` does not match expected `{}`",
                            encode_lower_hex(&current.snapshot_digest_blake3),
                            encode_lower_hex(&expected_target.snapshot_digest_blake3),
                        ),
                    });
                }
            }
            Err(err) => {
                issues.push(issue_from_error(&err));
            }
        }
    }

    let verified = issues.is_empty();
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_VOICEOVER_DUBBING_VERIFICATION_DIGEST_DOMAIN);
    hasher.update(&[u8::from(verified)]);
    hash_str(&mut hasher, &patch.patch_id);
    hash_str(&mut hasher, &patch.workspace_id);
    hasher.update(&patch.target_snapshot_digest_blake3);
    hasher.update(&current.snapshot_digest_blake3);
    hash_issues(&mut hasher, &issues);
    let report_digest_blake3 = *hasher.finalize().as_bytes();

    I18nVoiceoverDubbingVerificationReport {
        verified,
        patch_id: patch.patch_id.clone(),
        workspace_id: patch.workspace_id.clone(),
        expected_target_digest_blake3: patch.target_snapshot_digest_blake3,
        actual_current_digest_blake3: current.snapshot_digest_blake3,
        issues,
        report_digest_blake3,
    }
}

fn diff_cue_entry(
    base: &VoiceoverDubbingCueEntry,
    target: &VoiceoverDubbingCueEntry,
) -> VoiceoverDubbingCueDelta {
    let scene_id_change = if base.scene_id != target.scene_id {
        Some(VoiceoverStringChange {
            old_value: base.scene_id.clone(),
            new_value: target.scene_id.clone(),
        })
    } else {
        None
    };
    let speaker_id_change = if base.speaker_id != target.speaker_id {
        Some(VoiceoverStringChange {
            old_value: base.speaker_id.clone(),
            new_value: target.speaker_id.clone(),
        })
    } else {
        None
    };
    let master_duration_change = if base.master_duration_ms != target.master_duration_ms {
        Some(VoiceoverDurationChange {
            old_ms: base.master_duration_ms,
            new_ms: target.master_duration_ms,
        })
    } else {
        None
    };

    let mut added_tracks = BTreeMap::new();
    let mut removed_tracks = BTreeMap::new();
    let mut modified_tracks = BTreeMap::new();

    for (locale, base_track) in &base.tracks {
        match target.tracks.get(locale) {
            None => {
                removed_tracks.insert(locale.clone(), base_track.clone());
            }
            Some(target_track) => {
                if base_track != target_track {
                    modified_tracks.insert(
                        locale.clone(),
                        VoiceoverTrackModification {
                            old_track: base_track.clone(),
                            new_track: target_track.clone(),
                        },
                    );
                }
            }
        }
    }
    for (locale, target_track) in &target.tracks {
        if !base.tracks.contains_key(locale) {
            added_tracks.insert(locale.clone(), target_track.clone());
        }
    }

    VoiceoverDubbingCueDelta {
        scene_id_change,
        speaker_id_change,
        master_duration_change,
        added_tracks,
        removed_tracks,
        modified_tracks,
    }
}

fn collect_touched_locked_master_locales(
    snapshot: &I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
) -> Vec<String> {
    let mut touched = BTreeSet::new();
    if let Some(change) = &patch.payload.master_locale_change
        && snapshot.locked_master_locales.contains(&change.old_locale)
    {
        touched.insert(change.old_locale.clone());
    }
    for locale in &patch.payload.removed_locked_master_locales {
        if snapshot.locked_master_locales.contains(locale) {
            touched.insert(locale.clone());
        }
    }
    for cue in patch.payload.added_cues.values() {
        for locale in cue.tracks.keys() {
            if snapshot.locked_master_locales.contains(locale) {
                touched.insert(locale.clone());
            }
        }
    }
    for cue in patch.payload.removed_cues.values() {
        for locale in cue.tracks.keys() {
            if snapshot.locked_master_locales.contains(locale) {
                touched.insert(locale.clone());
            }
        }
    }
    for delta in patch.payload.modified_cues.values() {
        for locale in delta
            .added_tracks
            .keys()
            .chain(delta.removed_tracks.keys())
            .chain(delta.modified_tracks.keys())
        {
            if snapshot.locked_master_locales.contains(locale) {
                touched.insert(locale.clone());
            }
        }
    }
    touched.into_iter().collect()
}

fn collect_touched_protected_speaker_voices(
    snapshot: &I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
) -> Vec<String> {
    let mut touched = BTreeSet::new();

    for speaker_id in patch.payload.removed_protected_speaker_voices.keys() {
        if snapshot.protected_speaker_voices.contains_key(speaker_id) {
            touched.insert(format!("{speaker_id}:*"));
        }
    }

    for cue in patch.payload.added_cues.values() {
        for track in cue.tracks.values() {
            if snapshot.is_speaker_voice_protected(&cue.speaker_id, &track.voice_actor_id) {
                touched.insert(format!("{}:{}", cue.speaker_id, track.voice_actor_id));
            }
        }
    }
    for cue in patch.payload.removed_cues.values() {
        for track in cue.tracks.values() {
            if snapshot.is_speaker_voice_protected(&cue.speaker_id, &track.voice_actor_id) {
                touched.insert(format!("{}:{}", cue.speaker_id, track.voice_actor_id));
            }
        }
    }
    for (cue_id, delta) in &patch.payload.modified_cues {
        if let Some(base_cue) = snapshot.cues.get(cue_id) {
            if let Some(speaker_change) = &delta.speaker_id_change {
                if snapshot
                    .protected_speaker_voices
                    .contains_key(&speaker_change.old_value)
                {
                    touched.insert(format!("{}:*", speaker_change.old_value));
                }
                if snapshot
                    .protected_speaker_voices
                    .contains_key(&speaker_change.new_value)
                {
                    touched.insert(format!("{}:*", speaker_change.new_value));
                }
            }
            for track in delta.added_tracks.values() {
                if snapshot.is_speaker_voice_protected(&base_cue.speaker_id, &track.voice_actor_id)
                {
                    touched.insert(format!("{}:{}", base_cue.speaker_id, track.voice_actor_id));
                }
            }
            for track in delta.removed_tracks.values() {
                if snapshot.is_speaker_voice_protected(&base_cue.speaker_id, &track.voice_actor_id)
                {
                    touched.insert(format!("{}:{}", base_cue.speaker_id, track.voice_actor_id));
                }
            }
            for mod_track in delta.modified_tracks.values() {
                if snapshot.is_speaker_voice_protected(
                    &base_cue.speaker_id,
                    &mod_track.old_track.voice_actor_id,
                ) {
                    touched.insert(format!(
                        "{}:{}",
                        base_cue.speaker_id, mod_track.old_track.voice_actor_id
                    ));
                }
                if snapshot.is_speaker_voice_protected(
                    &base_cue.speaker_id,
                    &mod_track.new_track.voice_actor_id,
                ) {
                    touched.insert(format!(
                        "{}:{}",
                        base_cue.speaker_id, mod_track.new_track.voice_actor_id
                    ));
                }
            }
        }
    }

    touched.into_iter().collect()
}

fn enforce_policy_gates(
    snapshot: &I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
    options: &I18nVoiceoverDubbingApplyOptions,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
    let locked_locales = collect_touched_locked_master_locales(snapshot, patch);
    if !locked_locales.is_empty() {
        if !options.allow_locked_master_locale_mutation {
            return Err(
                I18nVoiceoverDubbingDeltaPatchError::LockedMasterLocaleMutationDenied {
                    locales: locked_locales,
                    reason: String::from("allow_locked_master_locale_mutation is false"),
                },
            );
        }
        if let Err(reason) = options.verify_approval_token() {
            return Err(
                I18nVoiceoverDubbingDeltaPatchError::LockedMasterLocaleMutationDenied {
                    locales: locked_locales,
                    reason,
                },
            );
        }
    }

    let protected_speakers = collect_touched_protected_speaker_voices(snapshot, patch);
    if !protected_speakers.is_empty() {
        if !options.allow_protected_speaker_voice_mutation {
            return Err(
                I18nVoiceoverDubbingDeltaPatchError::ProtectedSpeakerVoiceMutationDenied {
                    speakers: protected_speakers,
                    reason: String::from("allow_protected_speaker_voice_mutation is false"),
                },
            );
        }
        if let Err(reason) = options.verify_approval_token() {
            return Err(
                I18nVoiceoverDubbingDeltaPatchError::ProtectedSpeakerVoiceMutationDenied {
                    speakers: protected_speakers,
                    reason,
                },
            );
        }
    }

    Ok(())
}

fn simulate_apply_patch(
    base: &I18nVoiceoverDubbingSnapshot,
    patch: &I18nVoiceoverDubbingDeltaPatch,
) -> Result<I18nVoiceoverDubbingSnapshot, I18nVoiceoverDubbingDeltaPatchError> {
    let mut next = base.clone();

    if let Some(change) = &patch.payload.master_locale_change {
        if next.master_locale != change.old_locale {
            return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                reason: format!(
                    "expected master_locale `{}`, found `{}`",
                    change.old_locale, next.master_locale
                ),
            });
        }
        next.master_locale = change.new_locale.clone();
    }

    if let Some(change) = &patch.payload.budget_policy_change {
        if next.budget_policy != change.old_policy {
            return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                reason: String::from("budget_policy does not match expected old_policy"),
            });
        }
        next.budget_policy = change.new_policy;
    }

    for locale in &patch.payload.removed_locked_master_locales {
        if !next.locked_master_locales.remove(locale) {
            return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                reason: format!("locked master locale `{locale}` not found for removal"),
            });
        }
    }
    for locale in &patch.payload.added_locked_master_locales {
        if !next.locked_master_locales.insert(locale.clone()) {
            return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                reason: format!("locked master locale `{locale}` already exists"),
            });
        }
    }

    for (speaker_id, expected_voices) in &patch.payload.removed_protected_speaker_voices {
        let Some(existing) = next.protected_speaker_voices.get(speaker_id) else {
            return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                reason: format!("protected speaker `{speaker_id}` not found for removal"),
            });
        };
        if existing != expected_voices {
            return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                reason: format!("protected speaker `{speaker_id}` voice set mismatch on removal"),
            });
        }
        next.protected_speaker_voices.remove(speaker_id);
    }
    for (speaker_id, voices) in &patch.payload.added_protected_speaker_voices {
        if next.protected_speaker_voices.contains_key(speaker_id) {
            return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                reason: format!("protected speaker `{speaker_id}` already exists"),
            });
        }
        next.protected_speaker_voices
            .insert(speaker_id.clone(), voices.clone());
    }

    for (cue_id, expected_cue) in &patch.payload.removed_cues {
        let Some(existing) = next.cues.get(cue_id) else {
            return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                reason: format!("cue `{cue_id}` not found for removal"),
            });
        };
        if existing != expected_cue {
            return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                reason: format!("cue `{cue_id}` content mismatch on removal"),
            });
        }
        next.cues.remove(cue_id);
    }

    for (cue_id, cue) in &patch.payload.added_cues {
        if next.cues.contains_key(cue_id) {
            return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                reason: format!("cue `{cue_id}` already exists"),
            });
        }
        next.cues.insert(cue_id.clone(), cue.clone());
    }

    for (cue_id, delta) in &patch.payload.modified_cues {
        let Some(entry) = next.cues.get_mut(cue_id) else {
            return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                reason: format!("cue `{cue_id}` not found for modification"),
            });
        };
        if let Some(change) = &delta.scene_id_change {
            if entry.scene_id != change.old_value {
                return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                    reason: format!("cue `{cue_id}` scene_id mismatch"),
                });
            }
            entry.scene_id = change.new_value.clone();
        }
        if let Some(change) = &delta.speaker_id_change {
            if entry.speaker_id != change.old_value {
                return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                    reason: format!("cue `{cue_id}` speaker_id mismatch"),
                });
            }
            entry.speaker_id = change.new_value.clone();
        }
        if let Some(change) = &delta.master_duration_change {
            if entry.master_duration_ms != change.old_ms {
                return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                    reason: format!("cue `{cue_id}` master_duration_ms mismatch"),
                });
            }
            entry.master_duration_ms = change.new_ms;
        }
        for (locale, expected_track) in &delta.removed_tracks {
            let Some(existing) = entry.tracks.get(locale) else {
                return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                    reason: format!("cue `{cue_id}` track `{locale}` not found for removal"),
                });
            };
            if existing != expected_track {
                return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                    reason: format!("cue `{cue_id}` track `{locale}` mismatch on removal"),
                });
            }
            entry.tracks.remove(locale);
        }
        for (locale, track) in &delta.added_tracks {
            if entry.tracks.contains_key(locale) {
                return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                    reason: format!("cue `{cue_id}` track `{locale}` already exists"),
                });
            }
            entry.tracks.insert(locale.clone(), track.clone());
        }
        for (locale, modification) in &delta.modified_tracks {
            let Some(existing) = entry.tracks.get(locale) else {
                return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                    reason: format!("cue `{cue_id}` track `{locale}` not found for modification"),
                });
            };
            if existing != &modification.old_track {
                return Err(I18nVoiceoverDubbingDeltaPatchError::PatchConflict {
                    reason: format!("cue `{cue_id}` track `{locale}` mismatch on modification"),
                });
            }
            entry
                .tracks
                .insert(locale.clone(), modification.new_track.clone());
        }
    }

    next.recompute_digest();
    next.validate()?;
    if next.snapshot_digest_blake3 != patch.target_snapshot_digest_blake3 {
        return Err(I18nVoiceoverDubbingDeltaPatchError::TargetDigestMismatch {
            expected_hex: encode_lower_hex(&patch.target_snapshot_digest_blake3),
            actual_hex: encode_lower_hex(&next.snapshot_digest_blake3),
        });
    }
    Ok(next)
}

fn touched_cue_ids(payload: &I18nVoiceoverDubbingDeltaPayload) -> BTreeSet<&String> {
    payload
        .added_cues
        .keys()
        .chain(payload.removed_cues.keys())
        .chain(payload.modified_cues.keys())
        .collect()
}

fn touched_track_locales(delta: &VoiceoverDubbingCueDelta) -> BTreeSet<&String> {
    delta
        .added_tracks
        .keys()
        .chain(delta.removed_tracks.keys())
        .chain(delta.modified_tracks.keys())
        .collect()
}

fn issue_from_error(err: &I18nVoiceoverDubbingDeltaPatchError) -> I18nVoiceoverDubbingIssue {
    match err {
        I18nVoiceoverDubbingDeltaPatchError::LipSyncToleranceExceeded {
            cue_id, locale, ..
        } => I18nVoiceoverDubbingIssue {
            code: I18nVoiceoverDubbingIssueCode::LipSyncToleranceExceeded,
            cue_id: Some(cue_id.clone()),
            locale: Some(locale.clone()),
            message: err.to_string(),
        },
        I18nVoiceoverDubbingDeltaPatchError::DurationBudgetExceeded { cue_id, locale, .. } => {
            I18nVoiceoverDubbingIssue {
                code: I18nVoiceoverDubbingIssueCode::DurationBudgetExceeded,
                cue_id: Some(cue_id.clone()),
                locale: Some(locale.clone()),
                message: err.to_string(),
            }
        }
        I18nVoiceoverDubbingDeltaPatchError::CompressionRatioOutOfRange {
            cue_id, locale, ..
        } => I18nVoiceoverDubbingIssue {
            code: I18nVoiceoverDubbingIssueCode::CompressionRatioOutOfRange,
            cue_id: Some(cue_id.clone()),
            locale: Some(locale.clone()),
            message: err.to_string(),
        },
        I18nVoiceoverDubbingDeltaPatchError::InvalidTrackBinding { cue_id, locale, .. } => {
            I18nVoiceoverDubbingIssue {
                code: I18nVoiceoverDubbingIssueCode::InvalidTrackBinding,
                cue_id: Some(cue_id.clone()),
                locale: Some(locale.clone()),
                message: err.to_string(),
            }
        }
        I18nVoiceoverDubbingDeltaPatchError::TargetDigestMismatch { .. } => {
            I18nVoiceoverDubbingIssue {
                code: I18nVoiceoverDubbingIssueCode::TargetDigestMismatch,
                cue_id: None,
                locale: None,
                message: err.to_string(),
            }
        }
        I18nVoiceoverDubbingDeltaPatchError::LockedMasterLocaleMutationDenied {
            locales, ..
        } => I18nVoiceoverDubbingIssue {
            code: I18nVoiceoverDubbingIssueCode::LockedMasterLocaleMutationDenied,
            cue_id: None,
            locale: locales.first().cloned(),
            message: err.to_string(),
        },
        I18nVoiceoverDubbingDeltaPatchError::ProtectedSpeakerVoiceMutationDenied { .. } => {
            I18nVoiceoverDubbingIssue {
                code: I18nVoiceoverDubbingIssueCode::ProtectedSpeakerVoiceMutationDenied,
                cue_id: None,
                locale: None,
                message: err.to_string(),
            }
        }
        _ => I18nVoiceoverDubbingIssue {
            code: I18nVoiceoverDubbingIssueCode::PatchApplicationError,
            cue_id: None,
            locale: None,
            message: err.to_string(),
        },
    }
}

fn compute_preflight_digest(
    status: I18nVoiceoverDubbingPreflightStatus,
    patch_id: &str,
    workspace_id: &str,
    touched_locked_master_locales: &[String],
    touched_protected_speaker_voices: &[String],
    issues: &[I18nVoiceoverDubbingIssue],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_VOICEOVER_DUBBING_PREFLIGHT_DIGEST_DOMAIN);
    hash_str(&mut hasher, status.as_str());
    hash_str(&mut hasher, patch_id);
    hash_str(&mut hasher, workspace_id);
    hash_u64(&mut hasher, touched_locked_master_locales.len() as u64);
    for locale in touched_locked_master_locales {
        hash_str(&mut hasher, locale);
    }
    hash_u64(&mut hasher, touched_protected_speaker_voices.len() as u64);
    for speaker in touched_protected_speaker_voices {
        hash_str(&mut hasher, speaker);
    }
    hash_issues(&mut hasher, issues);
    *hasher.finalize().as_bytes()
}

fn compute_conflict_report_digest(
    patch_count: usize,
    conflicts: &[I18nVoiceoverDubbingConflict],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_VOICEOVER_DUBBING_CONFLICT_REPORT_DIGEST_DOMAIN);
    hash_u64(&mut hasher, patch_count as u64);
    hash_u64(&mut hasher, conflicts.len() as u64);
    for c in conflicts {
        hash_str(&mut hasher, c.kind.as_str());
        hash_str(&mut hasher, &c.patch_a_id);
        hash_str(&mut hasher, &c.patch_b_id);
        hash_opt_str(&mut hasher, c.cue_id.as_deref());
        hash_opt_str(&mut hasher, c.locale.as_deref());
        hash_str(&mut hasher, &c.detail);
    }
    *hasher.finalize().as_bytes()
}

fn hash_u32(hasher: &mut blake3::Hasher, value: u32) {
    hasher.update(&value.to_le_bytes());
}

fn hash_u64(hasher: &mut blake3::Hasher, value: u64) {
    hasher.update(&value.to_le_bytes());
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hash_u64(hasher, value.len() as u64);
    hasher.update(value.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(s) => {
            hasher.update(&[1]);
            hash_str(hasher, s);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_opt_u32(hasher: &mut blake3::Hasher, value: Option<u32>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hash_u32(hasher, v);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_str_set(hasher: &mut blake3::Hasher, set: &BTreeSet<String>) {
    hash_u64(hasher, set.len() as u64);
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_protected_speaker_voices(
    hasher: &mut blake3::Hasher,
    map: &BTreeMap<String, BTreeSet<String>>,
) {
    hash_u64(hasher, map.len() as u64);
    for (speaker_id, voices) in map {
        hash_str(hasher, speaker_id);
        hash_str_set(hasher, voices);
    }
}

fn hash_budget_policy(hasher: &mut blake3::Hasher, policy: &VoiceoverDubbingBudgetPolicy) {
    hash_u32(hasher, policy.lip_sync_tolerance_ms);
    hash_u32(hasher, policy.max_duration_expansion_bps);
    hash_u32(hasher, policy.max_duration_compression_bps);
    hash_u32(hasher, policy.max_track_duration_ms);
}

fn hash_track_binding(hasher: &mut blake3::Hasher, track: &VoiceoverTrackBinding) {
    hash_str(hasher, &track.audio_asset_path);
    hasher.update(&track.audio_content_blake3);
    hash_str(hasher, &track.voice_actor_id);
    hash_u32(hasher, track.start_ms);
    hash_u32(hasher, track.end_ms);
    hash_u32(hasher, track.duration_ms);
    hash_u32(hasher, track.lip_sync_offset_ms);
    hash_opt_u32(hasher, track.lip_sync_tolerance_override_ms);
    hash_opt_u32(hasher, track.duration_margin_bps_override);
    hash_u32(hasher, track.compression_ratio_bps);
    hash_u64(hasher, track.lip_sync_cues.len() as u64);
    for cue in &track.lip_sync_cues {
        hash_u32(hasher, cue.at_ms);
        hash_u32(hasher, cue.duration_ms);
        hash_str(hasher, cue.viseme.as_str());
        hasher.update(&cue.weight_permille.to_le_bytes());
    }
}

fn hash_cue_entry(hasher: &mut blake3::Hasher, entry: &VoiceoverDubbingCueEntry) {
    hash_str(hasher, &entry.cue_id);
    hash_str(hasher, &entry.scene_id);
    hash_str(hasher, &entry.speaker_id);
    hash_u32(hasher, entry.master_duration_ms);
    hash_u64(hasher, entry.tracks.len() as u64);
    for (locale, track) in &entry.tracks {
        hash_str(hasher, locale);
        hash_track_binding(hasher, track);
    }
}

fn hash_cue_delta(hasher: &mut blake3::Hasher, delta: &VoiceoverDubbingCueDelta) {
    match &delta.scene_id_change {
        Some(c) => {
            hasher.update(&[1]);
            hash_str(hasher, &c.old_value);
            hash_str(hasher, &c.new_value);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match &delta.speaker_id_change {
        Some(c) => {
            hasher.update(&[1]);
            hash_str(hasher, &c.old_value);
            hash_str(hasher, &c.new_value);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match &delta.master_duration_change {
        Some(c) => {
            hasher.update(&[1]);
            hash_u32(hasher, c.old_ms);
            hash_u32(hasher, c.new_ms);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hash_u64(hasher, delta.added_tracks.len() as u64);
    for (locale, track) in &delta.added_tracks {
        hash_str(hasher, locale);
        hash_track_binding(hasher, track);
    }
    hash_u64(hasher, delta.removed_tracks.len() as u64);
    for (locale, track) in &delta.removed_tracks {
        hash_str(hasher, locale);
        hash_track_binding(hasher, track);
    }
    hash_u64(hasher, delta.modified_tracks.len() as u64);
    for (locale, modification) in &delta.modified_tracks {
        hash_str(hasher, locale);
        hash_track_binding(hasher, &modification.old_track);
        hash_track_binding(hasher, &modification.new_track);
    }
}

fn hash_issues(hasher: &mut blake3::Hasher, issues: &[I18nVoiceoverDubbingIssue]) {
    hash_u64(hasher, issues.len() as u64);
    for issue in issues {
        hash_str(hasher, issue.code.as_str());
        hash_opt_str(hasher, issue.cue_id.as_deref());
        hash_opt_str(hasher, issue.locale.as_deref());
        hash_str(hasher, &issue.message);
    }
}

fn check_serialized_size(bytes: usize) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
    if bytes > MAX_I18N_VOICEOVER_DUBBING_DELTA_BYTES {
        return Err(I18nVoiceoverDubbingDeltaPatchError::SizeLimitExceeded {
            bytes,
            max_bytes: MAX_I18N_VOICEOVER_DUBBING_DELTA_BYTES,
        });
    }
    Ok(())
}

fn serialize_ron_canonical_into<T: Serialize>(
    value: &T,
    out: &mut String,
) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
    let config = PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line(String::from("\n"));
    let rendered = ron::ser::to_string_pretty(value, config).map_err(|err| {
        I18nVoiceoverDubbingDeltaPatchError::Serialize {
            format: "RON",
            message: err.to_string(),
        }
    })?;
    out.clear();
    out.reserve(rendered.len() + 1);
    for ch in rendered.chars() {
        if ch != '\r' {
            out.push(ch);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    check_serialized_size(out.len())
}

fn encode_lower_hex_into(bytes: &[u8; 32], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

fn encode_lower_hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    encode_lower_hex_into(bytes, &mut out);
    out
}

fn decode_lower_hex_32(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!("expected 64 hex chars, found {}", raw.len()));
    }
    let bytes = raw.as_bytes();
    let mut out = [0_u8; 32];
    for i in 0..32 {
        let hi = decode_lower_hex_nibble(bytes[i * 2])?;
        let lo = decode_lower_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_lower_hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(format!("invalid lowercase hex byte 0x{b:02x}")),
    }
}

fn write_json_str(value: &str, out: &mut String) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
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

fn write_json_hex32(bytes: &[u8; 32], out: &mut String) {
    out.push('"');
    encode_lower_hex_into(bytes, out);
    out.push('"');
}

fn write_json_opt_str(value: Option<&str>, out: &mut String) {
    match value {
        Some(s) => write_json_str(s, out),
        None => out.push_str("null"),
    }
}

fn write_json_opt_u32(value: Option<u32>, out: &mut String) {
    match value {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
}

fn write_json_str_set(set: &BTreeSet<String>, out: &mut String) {
    out.push('[');
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(item, out);
    }
    out.push(']');
}

fn write_json_str_slice(slice: &[String], out: &mut String) {
    out.push('[');
    for (idx, item) in slice.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(item, out);
    }
    out.push(']');
}

fn write_protected_speaker_voices_json(map: &BTreeMap<String, BTreeSet<String>>, out: &mut String) {
    out.push('{');
    for (idx, (speaker_id, voices)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(speaker_id, out);
        out.push(':');
        write_json_str_set(voices, out);
    }
    out.push('}');
}

fn write_budget_policy_json(policy: &VoiceoverDubbingBudgetPolicy, out: &mut String) {
    let _ = write!(
        out,
        "{{\"lip_sync_tolerance_ms\":{},\"max_duration_compression_bps\":{},\"max_duration_expansion_bps\":{},\"max_track_duration_ms\":{}}}",
        policy.lip_sync_tolerance_ms,
        policy.max_duration_compression_bps,
        policy.max_duration_expansion_bps,
        policy.max_track_duration_ms
    );
}

fn write_track_binding_json(track: &VoiceoverTrackBinding, out: &mut String) {
    out.push_str("{\"audio_asset_path\":");
    write_json_str(&track.audio_asset_path, out);
    out.push_str(",\"audio_content_blake3\":");
    write_json_hex32(&track.audio_content_blake3, out);
    let _ = write!(
        out,
        ",\"compression_ratio_bps\":{},\"duration_margin_bps_override\":",
        track.compression_ratio_bps
    );
    write_json_opt_u32(track.duration_margin_bps_override, out);
    let _ = write!(
        out,
        ",\"duration_ms\":{},\"end_ms\":{},\"lip_sync_cues\":[",
        track.duration_ms, track.end_ms
    );
    for (idx, cue) in track.lip_sync_cues.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"at_ms\":{},\"duration_ms\":{},\"viseme\":",
            cue.at_ms, cue.duration_ms
        );
        write_json_str(cue.viseme.as_str(), out);
        let _ = write!(out, ",\"weight_permille\":{}}}", cue.weight_permille);
    }
    let _ = write!(
        out,
        "],\"lip_sync_offset_ms\":{},\"lip_sync_tolerance_override_ms\":",
        track.lip_sync_offset_ms
    );
    write_json_opt_u32(track.lip_sync_tolerance_override_ms, out);
    let _ = write!(out, ",\"start_ms\":{},\"voice_actor_id\":", track.start_ms);
    write_json_str(&track.voice_actor_id, out);
    out.push('}');
}

fn write_cue_entry_json(entry: &VoiceoverDubbingCueEntry, out: &mut String) {
    out.push_str("{\"cue_id\":");
    write_json_str(&entry.cue_id, out);
    let _ = write!(
        out,
        ",\"master_duration_ms\":{},\"scene_id\":",
        entry.master_duration_ms
    );
    write_json_str(&entry.scene_id, out);
    out.push_str(",\"speaker_id\":");
    write_json_str(&entry.speaker_id, out);
    out.push_str(",\"tracks\":{");
    for (idx, (locale, track)) in entry.tracks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(locale, out);
        out.push(':');
        write_track_binding_json(track, out);
    }
    out.push_str("}}");
}

fn write_snapshot_json(snapshot: &I18nVoiceoverDubbingSnapshot, out: &mut String) {
    out.push_str("{\"budget_policy\":");
    write_budget_policy_json(&snapshot.budget_policy, out);
    out.push_str(",\"cues\":{");
    for (idx, (cue_id, entry)) in snapshot.cues.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(cue_id, out);
        out.push(':');
        write_cue_entry_json(entry, out);
    }
    out.push_str("},\"locked_master_locales\":");
    write_json_str_set(&snapshot.locked_master_locales, out);
    out.push_str(",\"master_locale\":");
    write_json_str(&snapshot.master_locale, out);
    out.push_str(",\"protected_speaker_voices\":");
    write_protected_speaker_voices_json(&snapshot.protected_speaker_voices, out);
    let _ = write!(
        out,
        ",\"schema_version\":{},\"snapshot_digest_blake3\":",
        snapshot.schema_version
    );
    write_json_hex32(&snapshot.snapshot_digest_blake3, out);
    out.push_str(",\"workspace_id\":");
    write_json_str(&snapshot.workspace_id, out);
    out.push('}');
}

fn write_cue_delta_json(delta: &VoiceoverDubbingCueDelta, out: &mut String) {
    out.push_str("{\"added_tracks\":{");
    for (idx, (locale, track)) in delta.added_tracks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(locale, out);
        out.push(':');
        write_track_binding_json(track, out);
    }
    out.push_str("},\"master_duration_change\":");
    match &delta.master_duration_change {
        Some(c) => {
            let _ = write!(out, "{{\"new_ms\":{},\"old_ms\":{}}}", c.new_ms, c.old_ms);
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"modified_tracks\":{");
    for (idx, (locale, modification)) in delta.modified_tracks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(locale, out);
        out.push_str(":{\"new_track\":");
        write_track_binding_json(&modification.new_track, out);
        out.push_str(",\"old_track\":");
        write_track_binding_json(&modification.old_track, out);
        out.push('}');
    }
    out.push_str("},\"removed_tracks\":{");
    for (idx, (locale, track)) in delta.removed_tracks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(locale, out);
        out.push(':');
        write_track_binding_json(track, out);
    }
    out.push_str("},\"scene_id_change\":");
    match &delta.scene_id_change {
        Some(c) => {
            out.push_str("{\"new_value\":");
            write_json_str(&c.new_value, out);
            out.push_str(",\"old_value\":");
            write_json_str(&c.old_value, out);
            out.push('}');
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"speaker_id_change\":");
    match &delta.speaker_id_change {
        Some(c) => {
            out.push_str("{\"new_value\":");
            write_json_str(&c.new_value, out);
            out.push_str(",\"old_value\":");
            write_json_str(&c.old_value, out);
            out.push('}');
        }
        None => out.push_str("null"),
    }
    out.push('}');
}

fn write_payload_json(payload: &I18nVoiceoverDubbingDeltaPayload, out: &mut String) {
    out.push_str("{\"added_cues\":{");
    for (idx, (cue_id, entry)) in payload.added_cues.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(cue_id, out);
        out.push(':');
        write_cue_entry_json(entry, out);
    }
    out.push_str("},\"added_locked_master_locales\":");
    write_json_str_set(&payload.added_locked_master_locales, out);
    out.push_str(",\"added_protected_speaker_voices\":");
    write_protected_speaker_voices_json(&payload.added_protected_speaker_voices, out);
    out.push_str(",\"budget_policy_change\":");
    match &payload.budget_policy_change {
        Some(c) => {
            out.push_str("{\"new_policy\":");
            write_budget_policy_json(&c.new_policy, out);
            out.push_str(",\"old_policy\":");
            write_budget_policy_json(&c.old_policy, out);
            out.push('}');
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"master_locale_change\":");
    match &payload.master_locale_change {
        Some(c) => {
            out.push_str("{\"new_locale\":");
            write_json_str(&c.new_locale, out);
            out.push_str(",\"old_locale\":");
            write_json_str(&c.old_locale, out);
            out.push('}');
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"modified_cues\":{");
    for (idx, (cue_id, delta)) in payload.modified_cues.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(cue_id, out);
        out.push(':');
        write_cue_delta_json(delta, out);
    }
    out.push_str("},\"removed_cues\":{");
    for (idx, (cue_id, entry)) in payload.removed_cues.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(cue_id, out);
        out.push(':');
        write_cue_entry_json(entry, out);
    }
    out.push_str("},\"removed_locked_master_locales\":");
    write_json_str_set(&payload.removed_locked_master_locales, out);
    out.push_str(",\"removed_protected_speaker_voices\":");
    write_protected_speaker_voices_json(&payload.removed_protected_speaker_voices, out);
    out.push('}');
}

fn write_patch_json(patch: &I18nVoiceoverDubbingDeltaPatch, out: &mut String) {
    out.push_str("{\"base_snapshot_digest_blake3\":");
    write_json_hex32(&patch.base_snapshot_digest_blake3, out);
    out.push_str(",\"patch_digest_blake3\":");
    write_json_hex32(&patch.patch_digest_blake3, out);
    out.push_str(",\"patch_id\":");
    write_json_str(&patch.patch_id, out);
    out.push_str(",\"payload\":");
    write_payload_json(&patch.payload, out);
    out.push_str(",\"payload_digest_blake3\":");
    write_json_hex32(&patch.payload_digest_blake3, out);
    let _ = write!(
        out,
        ",\"schema_version\":{},\"target_snapshot_digest_blake3\":",
        patch.schema_version
    );
    write_json_hex32(&patch.target_snapshot_digest_blake3, out);
    out.push_str(",\"workspace_id\":");
    write_json_str(&patch.workspace_id, out);
    out.push('}');
}

fn write_rollback_plan_json(plan: &I18nVoiceoverDubbingRollbackPlan, out: &mut String) {
    out.push_str("{\"forward_patch_digest_blake3\":");
    write_json_hex32(&plan.forward_patch_digest_blake3, out);
    out.push_str(",\"forward_patch_id\":");
    write_json_str(&plan.forward_patch_id, out);
    out.push_str(",\"rollback_patch\":");
    write_patch_json(&plan.rollback_patch, out);
    out.push_str(",\"rollback_plan_digest_blake3\":");
    write_json_hex32(&plan.rollback_plan_digest_blake3, out);
    let _ = write!(out, ",\"schema_version\":{}}}", plan.schema_version);
}

fn write_stats_json(stats: &I18nVoiceoverDubbingDeltaStats, out: &mut String) {
    let _ = write!(
        out,
        "{{\"added_cues\":{},\"added_locked_master_locales\":{},\"added_protected_speakers\":{},\"added_tracks\":{},\"budget_policy_changed\":{},\"master_locale_changed\":{},\"modified_cues\":{},\"modified_tracks\":{},\"removed_cues\":{},\"removed_locked_master_locales\":{},\"removed_protected_speakers\":{},\"removed_tracks\":{}}}",
        stats.added_cues,
        stats.added_locked_master_locales,
        stats.added_protected_speakers,
        stats.added_tracks,
        stats.budget_policy_changed,
        stats.master_locale_changed,
        stats.modified_cues,
        stats.modified_tracks,
        stats.removed_cues,
        stats.removed_locked_master_locales,
        stats.removed_protected_speakers,
        stats.removed_tracks
    );
}

fn write_issues_json(issues: &[I18nVoiceoverDubbingIssue], out: &mut String) {
    out.push('[');
    for (idx, issue) in issues.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"code\":");
        write_json_str(issue.code.as_str(), out);
        out.push_str(",\"cue_id\":");
        write_json_opt_str(issue.cue_id.as_deref(), out);
        out.push_str(",\"locale\":");
        write_json_opt_str(issue.locale.as_deref(), out);
        out.push_str(",\"message\":");
        write_json_str(&issue.message, out);
        out.push('}');
    }
    out.push(']');
}

fn write_preflight_report_json(report: &I18nVoiceoverDubbingPreflightReport, out: &mut String) {
    out.push_str("{\"issues\":");
    write_issues_json(&report.issues, out);
    out.push_str(",\"patch_id\":");
    write_json_str(&report.patch_id, out);
    out.push_str(",\"report_digest_blake3\":");
    write_json_hex32(&report.report_digest_blake3, out);
    out.push_str(",\"stats\":");
    write_stats_json(&report.stats, out);
    out.push_str(",\"status\":");
    write_json_str(report.status.as_str(), out);
    out.push_str(",\"touched_locked_master_locales\":");
    write_json_str_slice(&report.touched_locked_master_locales, out);
    out.push_str(",\"touched_protected_speaker_voices\":");
    write_json_str_slice(&report.touched_protected_speaker_voices, out);
    out.push_str(",\"workspace_id\":");
    write_json_str(&report.workspace_id, out);
    out.push('}');
}

fn write_diagnostic_report_json(report: &I18nVoiceoverDubbingDiagnosticReport, out: &mut String) {
    let _ = write!(
        out,
        "{{\"already_applied\":{},\"is_applicable\":{},\"issues\":",
        report.already_applied, report.is_applicable
    );
    write_issues_json(&report.issues, out);
    out.push_str(",\"patch_id\":");
    write_json_str(&report.patch_id, out);
    out.push_str(",\"report_digest_blake3\":");
    write_json_hex32(&report.report_digest_blake3, out);
    out.push_str(",\"stats\":");
    write_stats_json(&report.stats, out);
    out.push_str(",\"touched_locked_master_locales\":");
    write_json_str_slice(&report.touched_locked_master_locales, out);
    out.push_str(",\"touched_protected_speaker_voices\":");
    write_json_str_slice(&report.touched_protected_speaker_voices, out);
    out.push_str(",\"workspace_id\":");
    write_json_str(&report.workspace_id, out);
    out.push('}');
}

fn write_verification_report_json(
    report: &I18nVoiceoverDubbingVerificationReport,
    out: &mut String,
) {
    out.push_str("{\"actual_current_digest_blake3\":");
    write_json_hex32(&report.actual_current_digest_blake3, out);
    out.push_str(",\"expected_target_digest_blake3\":");
    write_json_hex32(&report.expected_target_digest_blake3, out);
    out.push_str(",\"issues\":");
    write_issues_json(&report.issues, out);
    out.push_str(",\"patch_id\":");
    write_json_str(&report.patch_id, out);
    out.push_str(",\"report_digest_blake3\":");
    write_json_hex32(&report.report_digest_blake3, out);
    let _ = write!(out, ",\"verified\":{},\"workspace_id\":", report.verified);
    write_json_str(&report.workspace_id, out);
    out.push('}');
}

fn write_conflict_report_json(report: &I18nVoiceoverDubbingConflictReport, out: &mut String) {
    out.push_str("{\"conflicts\":[");
    for (idx, c) in report.conflicts.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"cue_id\":");
        write_json_opt_str(c.cue_id.as_deref(), out);
        out.push_str(",\"detail\":");
        write_json_str(&c.detail, out);
        out.push_str(",\"kind\":");
        write_json_str(c.kind.as_str(), out);
        out.push_str(",\"locale\":");
        write_json_opt_str(c.locale.as_deref(), out);
        out.push_str(",\"patch_a_id\":");
        write_json_str(&c.patch_a_id, out);
        out.push_str(",\"patch_b_id\":");
        write_json_str(&c.patch_b_id, out);
        out.push('}');
    }
    let _ = write!(
        out,
        "],\"has_conflicts\":{},\"patch_count\":{},\"report_digest_blake3\":",
        report.has_conflicts, report.patch_count
    );
    write_json_hex32(&report.report_digest_blake3, out);
    out.push('}');
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
    Null,
    Bool(bool),
    UInt(u64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn parse(raw: &'a str) -> Result<JsonValue, I18nVoiceoverDubbingDeltaPatchError> {
        let mut parser = Self {
            bytes: raw.as_bytes(),
            pos: 0,
        };
        let value = parser.parse_value(0)?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(json_err("trailing characters after JSON value"));
        }
        Ok(value)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, I18nVoiceoverDubbingDeltaPatchError> {
        if depth > MAX_JSON_NESTING_DEPTH {
            return Err(json_err("JSON nesting depth exceeded"));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(json_err("unexpected end of JSON input"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.expect_literal(b"true").map(|()| JsonValue::Bool(true)),
            b'f' => self
                .expect_literal(b"false")
                .map(|()| JsonValue::Bool(false)),
            b'n' => self.expect_literal(b"null").map(|()| JsonValue::Null),
            b'0'..=b'9' => self.parse_uint().map(JsonValue::UInt),
            b'-' => Err(json_err(
                "negative numbers are not supported in voiceover JSON",
            )),
            _ => Err(json_err(format!("unexpected byte 0x{b:02x}"))),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), I18nVoiceoverDubbingDeltaPatchError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(json_err("invalid JSON literal"))
        }
    }

    fn parse_uint(&mut self) -> Result<u64, I18nVoiceoverDubbingDeltaPatchError> {
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if let Some(next) = self.peek()
                && next.is_ascii_digit()
            {
                return Err(json_err("leading zeros are not allowed in JSON numbers"));
            }
        } else {
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(json_err(
                "floating-point numbers are forbidden in deterministic JSON",
            ));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| json_err(err.to_string()))?;
        slice
            .parse::<u64>()
            .map_err(|err| json_err(format!("invalid integer `{slice}`: {err}")))
    }

    fn parse_string(&mut self) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
        if self.peek() != Some(b'"') {
            return Err(json_err("expected '\"'"));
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
                let Some(esc) = self.peek() else {
                    return Err(json_err("unterminated escape sequence"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(json_err("incomplete \\uXXXX escape"));
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|err| json_err(err.to_string()))?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|err| json_err(err.to_string()))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| json_err("invalid unicode scalar in \\uXXXX"))?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    _ => return Err(json_err(format!("unsupported escape `\\{}`", esc as char))),
                }
                continue;
            }
            if b < 0x20 {
                return Err(json_err("unescaped control character in JSON string"));
            }
            let rest = std::str::from_utf8(&self.bytes[self.pos..])
                .map_err(|err| json_err(err.to_string()))?;
            let Some(ch) = rest.chars().next() else {
                return Err(json_err("unterminated JSON string"));
            };
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(json_err("unterminated JSON string"))
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, I18nVoiceoverDubbingDeltaPatchError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(json_err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, I18nVoiceoverDubbingDeltaPatchError> {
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
                return Err(json_err("expected ':' after object key"));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(json_err(format!("duplicate JSON object key `{key}`")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(json_err("expected ',' or '}' in JSON object")),
            }
        }
    }
}

fn json_err(message: impl Into<String>) -> I18nVoiceoverDubbingDeltaPatchError {
    I18nVoiceoverDubbingDeltaPatchError::Deserialize {
        format: "JSON",
        message: message.into(),
    }
}

fn expect_obj<'a>(
    value: &'a JsonValue,
    expected_keys: &[&str],
) -> Result<&'a BTreeMap<String, JsonValue>, I18nVoiceoverDubbingDeltaPatchError> {
    let JsonValue::Object(map) = value else {
        return Err(json_err("expected JSON object"));
    };
    for key in map.keys() {
        if !expected_keys.contains(&key.as_str()) {
            return Err(json_err(format!("unknown JSON field `{key}`")));
        }
    }
    Ok(map)
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a JsonValue, I18nVoiceoverDubbingDeltaPatchError> {
    map.get(key)
        .ok_or_else(|| json_err(format!("missing required JSON field `{key}`")))
}

fn expect_str(value: &JsonValue) -> Result<String, I18nVoiceoverDubbingDeltaPatchError> {
    match value {
        JsonValue::Str(s) => Ok(s.clone()),
        _ => Err(json_err("expected JSON string")),
    }
}

fn expect_u32(value: &JsonValue) -> Result<u32, I18nVoiceoverDubbingDeltaPatchError> {
    match value {
        JsonValue::UInt(n) => u32::try_from(*n).map_err(|_| json_err("integer overflows u32")),
        _ => Err(json_err("expected JSON unsigned integer")),
    }
}

fn expect_u16(value: &JsonValue) -> Result<u16, I18nVoiceoverDubbingDeltaPatchError> {
    match value {
        JsonValue::UInt(n) => u16::try_from(*n).map_err(|_| json_err("integer overflows u16")),
        _ => Err(json_err("expected JSON unsigned integer")),
    }
}

fn expect_opt_u32(value: &JsonValue) -> Result<Option<u32>, I18nVoiceoverDubbingDeltaPatchError> {
    match value {
        JsonValue::Null => Ok(None),
        _ => expect_u32(value).map(Some),
    }
}

fn expect_hex32(value: &JsonValue) -> Result<[u8; 32], I18nVoiceoverDubbingDeltaPatchError> {
    let s = expect_str(value)?;
    decode_lower_hex_32(&s).map_err(json_err)
}

fn expect_str_set(
    value: &JsonValue,
) -> Result<BTreeSet<String>, I18nVoiceoverDubbingDeltaPatchError> {
    let JsonValue::Array(items) = value else {
        return Err(json_err("expected JSON array"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        set.insert(expect_str(item)?);
    }
    Ok(set)
}

fn parse_protected_speaker_voices_json(
    value: &JsonValue,
) -> Result<BTreeMap<String, BTreeSet<String>>, I18nVoiceoverDubbingDeltaPatchError> {
    let JsonValue::Object(map) = value else {
        return Err(json_err(
            "expected JSON object for protected_speaker_voices",
        ));
    };
    let mut out = BTreeMap::new();
    for (speaker, voices_val) in map {
        out.insert(speaker.clone(), expect_str_set(voices_val)?);
    }
    Ok(out)
}

fn parse_budget_policy_json(
    value: &JsonValue,
) -> Result<VoiceoverDubbingBudgetPolicy, I18nVoiceoverDubbingDeltaPatchError> {
    let map = expect_obj(
        value,
        &[
            "lip_sync_tolerance_ms",
            "max_duration_compression_bps",
            "max_duration_expansion_bps",
            "max_track_duration_ms",
        ],
    )?;
    Ok(VoiceoverDubbingBudgetPolicy {
        lip_sync_tolerance_ms: expect_u32(req_field(map, "lip_sync_tolerance_ms")?)?,
        max_duration_expansion_bps: expect_u32(req_field(map, "max_duration_expansion_bps")?)?,
        max_duration_compression_bps: expect_u32(req_field(map, "max_duration_compression_bps")?)?,
        max_track_duration_ms: expect_u32(req_field(map, "max_track_duration_ms")?)?,
    })
}

fn parse_viseme(raw: &str) -> Result<LipSyncViseme, I18nVoiceoverDubbingDeltaPatchError> {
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
        other => Err(json_err(format!("unknown LipSyncViseme `{other}`"))),
    }
}

fn parse_track_binding_json(
    value: &JsonValue,
) -> Result<VoiceoverTrackBinding, I18nVoiceoverDubbingDeltaPatchError> {
    let map = expect_obj(
        value,
        &[
            "audio_asset_path",
            "audio_content_blake3",
            "compression_ratio_bps",
            "duration_margin_bps_override",
            "duration_ms",
            "end_ms",
            "lip_sync_cues",
            "lip_sync_offset_ms",
            "lip_sync_tolerance_override_ms",
            "start_ms",
            "voice_actor_id",
        ],
    )?;
    let JsonValue::Array(cue_vals) = req_field(map, "lip_sync_cues")? else {
        return Err(json_err("expected JSON array for lip_sync_cues"));
    };
    let mut lip_sync_cues = Vec::with_capacity(cue_vals.len());
    for cue_val in cue_vals {
        let cue_map = expect_obj(
            cue_val,
            &["at_ms", "duration_ms", "viseme", "weight_permille"],
        )?;
        lip_sync_cues.push(LipSyncCue {
            at_ms: expect_u32(req_field(cue_map, "at_ms")?)?,
            duration_ms: expect_u32(req_field(cue_map, "duration_ms")?)?,
            viseme: parse_viseme(&expect_str(req_field(cue_map, "viseme")?)?)?,
            weight_permille: expect_u16(req_field(cue_map, "weight_permille")?)?,
        });
    }
    Ok(VoiceoverTrackBinding {
        audio_asset_path: expect_str(req_field(map, "audio_asset_path")?)?,
        audio_content_blake3: expect_hex32(req_field(map, "audio_content_blake3")?)?,
        voice_actor_id: expect_str(req_field(map, "voice_actor_id")?)?,
        start_ms: expect_u32(req_field(map, "start_ms")?)?,
        end_ms: expect_u32(req_field(map, "end_ms")?)?,
        duration_ms: expect_u32(req_field(map, "duration_ms")?)?,
        lip_sync_offset_ms: expect_u32(req_field(map, "lip_sync_offset_ms")?)?,
        lip_sync_tolerance_override_ms: expect_opt_u32(req_field(
            map,
            "lip_sync_tolerance_override_ms",
        )?)?,
        duration_margin_bps_override: expect_opt_u32(req_field(
            map,
            "duration_margin_bps_override",
        )?)?,
        compression_ratio_bps: expect_u32(req_field(map, "compression_ratio_bps")?)?,
        lip_sync_cues,
    })
}

fn parse_tracks_map_json(
    value: &JsonValue,
) -> Result<BTreeMap<String, VoiceoverTrackBinding>, I18nVoiceoverDubbingDeltaPatchError> {
    let JsonValue::Object(map) = value else {
        return Err(json_err("expected JSON object for tracks map"));
    };
    let mut out = BTreeMap::new();
    for (locale, track_val) in map {
        out.insert(locale.clone(), parse_track_binding_json(track_val)?);
    }
    Ok(out)
}

fn parse_cue_entry_json(
    value: &JsonValue,
) -> Result<VoiceoverDubbingCueEntry, I18nVoiceoverDubbingDeltaPatchError> {
    let map = expect_obj(
        value,
        &[
            "cue_id",
            "master_duration_ms",
            "scene_id",
            "speaker_id",
            "tracks",
        ],
    )?;
    Ok(VoiceoverDubbingCueEntry {
        cue_id: expect_str(req_field(map, "cue_id")?)?,
        scene_id: expect_str(req_field(map, "scene_id")?)?,
        speaker_id: expect_str(req_field(map, "speaker_id")?)?,
        master_duration_ms: expect_u32(req_field(map, "master_duration_ms")?)?,
        tracks: parse_tracks_map_json(req_field(map, "tracks")?)?,
    })
}

fn parse_cues_map_json(
    value: &JsonValue,
) -> Result<BTreeMap<String, VoiceoverDubbingCueEntry>, I18nVoiceoverDubbingDeltaPatchError> {
    let JsonValue::Object(map) = value else {
        return Err(json_err("expected JSON object for cues map"));
    };
    let mut out = BTreeMap::new();
    for (cue_id, entry_val) in map {
        out.insert(cue_id.clone(), parse_cue_entry_json(entry_val)?);
    }
    Ok(out)
}

fn parse_snapshot_json(
    value: &JsonValue,
) -> Result<I18nVoiceoverDubbingSnapshot, I18nVoiceoverDubbingDeltaPatchError> {
    let map = expect_obj(
        value,
        &[
            "budget_policy",
            "cues",
            "locked_master_locales",
            "master_locale",
            "protected_speaker_voices",
            "schema_version",
            "snapshot_digest_blake3",
            "workspace_id",
        ],
    )?;
    Ok(I18nVoiceoverDubbingSnapshot {
        schema_version: expect_u32(req_field(map, "schema_version")?)?,
        workspace_id: expect_str(req_field(map, "workspace_id")?)?,
        master_locale: expect_str(req_field(map, "master_locale")?)?,
        budget_policy: parse_budget_policy_json(req_field(map, "budget_policy")?)?,
        locked_master_locales: expect_str_set(req_field(map, "locked_master_locales")?)?,
        protected_speaker_voices: parse_protected_speaker_voices_json(req_field(
            map,
            "protected_speaker_voices",
        )?)?,
        cues: parse_cues_map_json(req_field(map, "cues")?)?,
        snapshot_digest_blake3: expect_hex32(req_field(map, "snapshot_digest_blake3")?)?,
    })
}

fn parse_string_change_opt(
    value: &JsonValue,
) -> Result<Option<VoiceoverStringChange>, I18nVoiceoverDubbingDeltaPatchError> {
    match value {
        JsonValue::Null => Ok(None),
        _ => {
            let map = expect_obj(value, &["new_value", "old_value"])?;
            Ok(Some(VoiceoverStringChange {
                old_value: expect_str(req_field(map, "old_value")?)?,
                new_value: expect_str(req_field(map, "new_value")?)?,
            }))
        }
    }
}

fn parse_cue_delta_json(
    value: &JsonValue,
) -> Result<VoiceoverDubbingCueDelta, I18nVoiceoverDubbingDeltaPatchError> {
    let map = expect_obj(
        value,
        &[
            "added_tracks",
            "master_duration_change",
            "modified_tracks",
            "removed_tracks",
            "scene_id_change",
            "speaker_id_change",
        ],
    )?;
    let master_duration_change = match req_field(map, "master_duration_change")? {
        JsonValue::Null => None,
        other => {
            let dm = expect_obj(other, &["new_ms", "old_ms"])?;
            Some(VoiceoverDurationChange {
                old_ms: expect_u32(req_field(dm, "old_ms")?)?,
                new_ms: expect_u32(req_field(dm, "new_ms")?)?,
            })
        }
    };
    let JsonValue::Object(mod_map) = req_field(map, "modified_tracks")? else {
        return Err(json_err("expected JSON object for modified_tracks"));
    };
    let mut modified_tracks = BTreeMap::new();
    for (locale, mod_val) in mod_map {
        let mm = expect_obj(mod_val, &["new_track", "old_track"])?;
        modified_tracks.insert(
            locale.clone(),
            VoiceoverTrackModification {
                old_track: parse_track_binding_json(req_field(mm, "old_track")?)?,
                new_track: parse_track_binding_json(req_field(mm, "new_track")?)?,
            },
        );
    }
    Ok(VoiceoverDubbingCueDelta {
        scene_id_change: parse_string_change_opt(req_field(map, "scene_id_change")?)?,
        speaker_id_change: parse_string_change_opt(req_field(map, "speaker_id_change")?)?,
        master_duration_change,
        added_tracks: parse_tracks_map_json(req_field(map, "added_tracks")?)?,
        removed_tracks: parse_tracks_map_json(req_field(map, "removed_tracks")?)?,
        modified_tracks,
    })
}

fn parse_payload_json(
    value: &JsonValue,
) -> Result<I18nVoiceoverDubbingDeltaPayload, I18nVoiceoverDubbingDeltaPatchError> {
    let map = expect_obj(
        value,
        &[
            "added_cues",
            "added_locked_master_locales",
            "added_protected_speaker_voices",
            "budget_policy_change",
            "master_locale_change",
            "modified_cues",
            "removed_cues",
            "removed_locked_master_locales",
            "removed_protected_speaker_voices",
        ],
    )?;
    let master_locale_change = match req_field(map, "master_locale_change")? {
        JsonValue::Null => None,
        other => {
            let lm = expect_obj(other, &["new_locale", "old_locale"])?;
            Some(VoiceoverLocaleChange {
                old_locale: expect_str(req_field(lm, "old_locale")?)?,
                new_locale: expect_str(req_field(lm, "new_locale")?)?,
            })
        }
    };
    let budget_policy_change = match req_field(map, "budget_policy_change")? {
        JsonValue::Null => None,
        other => {
            let bm = expect_obj(other, &["new_policy", "old_policy"])?;
            Some(VoiceoverBudgetPolicyChange {
                old_policy: parse_budget_policy_json(req_field(bm, "old_policy")?)?,
                new_policy: parse_budget_policy_json(req_field(bm, "new_policy")?)?,
            })
        }
    };
    let JsonValue::Object(mod_cues_raw) = req_field(map, "modified_cues")? else {
        return Err(json_err("expected JSON object for modified_cues"));
    };
    let mut modified_cues = BTreeMap::new();
    for (cue_id, delta_val) in mod_cues_raw {
        modified_cues.insert(cue_id.clone(), parse_cue_delta_json(delta_val)?);
    }
    Ok(I18nVoiceoverDubbingDeltaPayload {
        master_locale_change,
        budget_policy_change,
        added_locked_master_locales: expect_str_set(req_field(
            map,
            "added_locked_master_locales",
        )?)?,
        removed_locked_master_locales: expect_str_set(req_field(
            map,
            "removed_locked_master_locales",
        )?)?,
        added_protected_speaker_voices: parse_protected_speaker_voices_json(req_field(
            map,
            "added_protected_speaker_voices",
        )?)?,
        removed_protected_speaker_voices: parse_protected_speaker_voices_json(req_field(
            map,
            "removed_protected_speaker_voices",
        )?)?,
        added_cues: parse_cues_map_json(req_field(map, "added_cues")?)?,
        removed_cues: parse_cues_map_json(req_field(map, "removed_cues")?)?,
        modified_cues,
    })
}

fn parse_patch_json(
    value: &JsonValue,
) -> Result<I18nVoiceoverDubbingDeltaPatch, I18nVoiceoverDubbingDeltaPatchError> {
    let map = expect_obj(
        value,
        &[
            "base_snapshot_digest_blake3",
            "patch_digest_blake3",
            "patch_id",
            "payload",
            "payload_digest_blake3",
            "schema_version",
            "target_snapshot_digest_blake3",
            "workspace_id",
        ],
    )?;
    Ok(I18nVoiceoverDubbingDeltaPatch {
        schema_version: expect_u32(req_field(map, "schema_version")?)?,
        patch_id: expect_str(req_field(map, "patch_id")?)?,
        workspace_id: expect_str(req_field(map, "workspace_id")?)?,
        base_snapshot_digest_blake3: expect_hex32(req_field(map, "base_snapshot_digest_blake3")?)?,
        target_snapshot_digest_blake3: expect_hex32(req_field(
            map,
            "target_snapshot_digest_blake3",
        )?)?,
        payload: parse_payload_json(req_field(map, "payload")?)?,
        payload_digest_blake3: expect_hex32(req_field(map, "payload_digest_blake3")?)?,
        patch_digest_blake3: expect_hex32(req_field(map, "patch_digest_blake3")?)?,
    })
}

fn parse_rollback_plan_json(
    value: &JsonValue,
) -> Result<I18nVoiceoverDubbingRollbackPlan, I18nVoiceoverDubbingDeltaPatchError> {
    let map = expect_obj(
        value,
        &[
            "forward_patch_digest_blake3",
            "forward_patch_id",
            "rollback_patch",
            "rollback_plan_digest_blake3",
            "schema_version",
        ],
    )?;
    Ok(I18nVoiceoverDubbingRollbackPlan {
        schema_version: expect_u32(req_field(map, "schema_version")?)?,
        forward_patch_id: expect_str(req_field(map, "forward_patch_id")?)?,
        forward_patch_digest_blake3: expect_hex32(req_field(map, "forward_patch_digest_blake3")?)?,
        rollback_patch: parse_patch_json(req_field(map, "rollback_patch")?)?,
        rollback_plan_digest_blake3: expect_hex32(req_field(map, "rollback_plan_digest_blake3")?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_track(
        path: &str,
        actor: &str,
        start_ms: u32,
        duration_ms: u32,
        lip_sync_offset_ms: u32,
    ) -> VoiceoverTrackBinding {
        VoiceoverTrackBinding {
            audio_asset_path: String::from(path),
            audio_content_blake3: *blake3::hash(path.as_bytes()).as_bytes(),
            voice_actor_id: String::from(actor),
            start_ms,
            end_ms: start_ms + duration_ms,
            duration_ms,
            lip_sync_offset_ms,
            lip_sync_tolerance_override_ms: None,
            duration_margin_bps_override: None,
            compression_ratio_bps: VOICEOVER_BPS_DENOMINATOR,
            lip_sync_cues: vec![LipSyncCue {
                at_ms: 50,
                duration_ms: 150,
                viseme: LipSyncViseme::AA,
                weight_permille: 800,
            }],
        }
    }

    fn sample_snapshot() -> I18nVoiceoverDubbingSnapshot {
        let mut tracks = BTreeMap::new();
        tracks.insert(
            String::from("en-US"),
            sample_track("audio/vo/en_us/ch1_01.ogg", "va_en_hero", 0, 2_000, 20),
        );
        tracks.insert(
            String::from("zh-CN"),
            sample_track("audio/vo/zh_cn/ch1_01.ogg", "va_zh_hero", 0, 2_100, 40),
        );
        I18nVoiceoverDubbingSnapshotBuilder::new("ws.dubbing.main")
            .master_locale("en-US")
            .lock_master_locale("en-US")
            .protect_speaker_voice("spk_hero", "va_en_hero")
            .add_cue(VoiceoverDubbingCueEntry {
                cue_id: String::from("dlg.ch1.intro_01"),
                scene_id: String::from("scene.ch1.opening"),
                speaker_id: String::from("spk_hero"),
                master_duration_ms: 2_000,
                tracks,
            })
            .expect("add cue")
            .build()
            .expect("build snapshot")
    }

    #[test]
    fn unit_plan_apply_verify_rollback_and_codecs() {
        let base = sample_snapshot();
        let mut target = base.clone();
        target
            .cues
            .get_mut("dlg.ch1.intro_01")
            .expect("cue")
            .tracks
            .insert(
                String::from("ja-JP"),
                sample_track("audio/vo/ja_jp/ch1_01.ogg", "va_ja_hero", 0, 2_200, 60),
            );
        target.recompute_digest();

        let (patch, rollback) = plan_i18n_voiceover_dubbing_delta_with_rollback(
            "patch.add_ja",
            "patch.add_ja.rb",
            &base,
            &target,
        )
        .expect("plan with rollback");

        let preflight = preflight_i18n_voiceover_dubbing_delta(&base, &patch);
        assert_eq!(preflight.status, I18nVoiceoverDubbingPreflightStatus::Ready);

        let (applied, outcome) =
            apply_i18n_voiceover_dubbing_delta_cloned(&base, &patch).expect("apply");
        assert_eq!(outcome.status, I18nVoiceoverDubbingApplyStatus::Applied);
        assert_eq!(applied, target);

        let verified = verify_i18n_voiceover_dubbing_delta(&base, &applied, &patch);
        assert!(verified.verified);

        let (rolled_back, rb_outcome) =
            apply_i18n_voiceover_dubbing_delta_rollback_cloned(&applied, &rollback)
                .expect("rollback");
        assert_eq!(rb_outcome.status, I18nVoiceoverDubbingApplyStatus::Applied);
        assert_eq!(rolled_back, base);

        let ron_text = patch.to_ron_canonical().expect("ron");
        assert_eq!(
            I18nVoiceoverDubbingDeltaPatch::from_ron_str(&ron_text).expect("parse ron"),
            patch
        );
        let json_text = patch.to_json_canonical().expect("json");
        assert_eq!(
            I18nVoiceoverDubbingDeltaPatch::from_json_str(&json_text).expect("parse json"),
            patch
        );
    }

    #[test]
    fn unit_rejects_lip_sync_and_duration_bps_budget_overflow() {
        let mut snap = sample_snapshot();
        snap.cues
            .get_mut("dlg.ch1.intro_01")
            .expect("cue")
            .tracks
            .get_mut("zh-CN")
            .expect("zh track")
            .lip_sync_offset_ms = 250;
        snap.recompute_digest();
        assert!(matches!(
            snap.validate(),
            Err(I18nVoiceoverDubbingDeltaPatchError::LipSyncToleranceExceeded { .. })
        ));

        let mut snap2 = sample_snapshot();
        let zh = snap2
            .cues
            .get_mut("dlg.ch1.intro_01")
            .expect("cue")
            .tracks
            .get_mut("zh-CN")
            .expect("zh track");
        zh.duration_ms = 2_600;
        zh.end_ms = 2_600;
        snap2.recompute_digest();
        assert!(matches!(
            snap2.validate(),
            Err(I18nVoiceoverDubbingDeltaPatchError::DurationBudgetExceeded { .. })
        ));
    }
}
